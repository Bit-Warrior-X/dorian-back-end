package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"sync"
	"time"

	"vue-project-backend/internal/remotesvc"
)

// hostMetricsCache shares SSH host-metric probes between requests. Every open
// Edges or Overview page polls host metrics; without sharing, each poll from
// each browser opens its own SSH session to every edge. A result is reused for
// hostMetricsFreshTTL, and a failed probe for hostMetricsFailTTL, so an edge
// that refuses our login is not retried every few seconds (to the edge's sshd
// that looks like password guessing). Callers asking for the same edge while a
// probe runs wait for it. Entries are keyed by a hash of the SSH target, so
// changing an edge's address, port, user or credentials probes again at once.
type hostMetricsCache struct {
	mu      sync.Mutex
	entries map[int64]*hostMetricsEntry
	now     func() time.Time
	probe   func(context.Context, remotesvc.SSHTarget) (remotesvc.HostMetrics, error)
	fresh   time.Duration
	fail    time.Duration
	timeout time.Duration
}

type hostMetricsEntry struct {
	fingerprint string
	at          time.Time
	metrics     remotesvc.HostMetrics
	err         error
	running     chan struct{} // closed when the probe in flight finishes
}

const (
	hostMetricsFreshTTL = 10 * time.Second
	hostMetricsFailTTL  = 60 * time.Second
)

var panelHostMetrics = newHostMetricsCache(remotesvc.ProbeHostMetrics)

func newHostMetricsCache(probe func(context.Context, remotesvc.SSHTarget) (remotesvc.HostMetrics, error)) *hostMetricsCache {
	return &hostMetricsCache{
		entries: map[int64]*hostMetricsEntry{},
		now:     time.Now,
		probe:   probe,
		fresh:   hostMetricsFreshTTL,
		fail:    hostMetricsFailTTL,
		timeout: remoteHostMetricsTimeout,
	}
}

func sshTargetFingerprint(t remotesvc.SSHTarget) string {
	h := sha256.New()
	for _, part := range []string{t.Host, t.Port, t.User, t.Password, t.PrivateKey, t.KeyPassphrase} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// get returns cached metrics for the edge or probes it. ctx only bounds how
// long this caller waits; the probe itself runs on its own timeout so one
// caller leaving does not fail the others waiting on it.
func (c *hostMetricsCache) get(ctx context.Context, serverID int64, target remotesvc.SSHTarget) (remotesvc.HostMetrics, error) {
	fp := sshTargetFingerprint(target)

	c.mu.Lock()
	entry := c.entries[serverID]
	if entry != nil && entry.fingerprint == fp {
		if running := entry.running; running != nil {
			c.mu.Unlock()
			select {
			case <-running:
			case <-ctx.Done():
				return remotesvc.HostMetrics{}, ctx.Err()
			}
			c.mu.Lock()
			metrics, err := entry.metrics, entry.err
			c.mu.Unlock()
			return metrics, err
		}
		ttl := c.fresh
		if entry.err != nil {
			ttl = c.fail
		}
		if c.now().Sub(entry.at) < ttl {
			metrics, err := entry.metrics, entry.err
			c.mu.Unlock()
			return metrics, err
		}
	}
	entry = &hostMetricsEntry{fingerprint: fp, running: make(chan struct{})}
	c.entries[serverID] = entry
	c.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(context.Background(), c.timeout)
	metrics, err := c.probe(probeCtx, target)
	cancel()
	if err != nil {
		log.Printf("[api] host metrics probe server=%d ssh_target=%s@%s:%s failed (next try in %s): %v",
			serverID, target.User, target.Host, target.Port, c.fail, err)
	}

	c.mu.Lock()
	entry.metrics, entry.err, entry.at = metrics, err, c.now()
	close(entry.running)
	entry.running = nil
	c.mu.Unlock()
	return metrics, err
}
