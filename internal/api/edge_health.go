package api

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"sync"
	"time"

	"vue-project-backend/internal/store"
)

// Edge health: every authenticated edge report (metrics, config snapshot,
// XDP, cache hits, attacks, Shield) counts as a heartbeat. Edges send
// metrics about once a minute. An edge silent for edgeOfflineAfter raises an
// "Edge offline" alarm for admins and the edge's users (bell and webhooks);
// its next report resolves it with "Edge back online".
//
// State and last-seen live in edge_health, so a panel restart neither
// forgets an outage nor raises it twice. For edgeHealthBootGrace after the
// panel starts, no edge is marked offline: reports were refused while the
// panel was down, so last-seen is stale for every edge until they report again.
// Edges that never reported (not installed yet) are not watched.

const (
	edgeOfflineAfter     = 5 * time.Minute
	edgeHealthBootGrace  = 3 * time.Minute
	edgeHealthTick       = 30 * time.Second
	edgeSeenWriteEvery   = 30 * time.Second
	edgeHealthNotifyKind = "edge"
)

type edgeHealthMonitor struct {
	store         store.EdgeHealthStore
	db            *sql.DB
	notifications store.NotificationStore
	now           func() time.Time
	started       time.Time

	mu        sync.Mutex
	lastWrite map[int64]time.Time
}

// panelEdgeHealth is set by startEdgeHealth; nil disables heartbeats.
var panelEdgeHealth *edgeHealthMonitor

func newEdgeHealthMonitor(health store.EdgeHealthStore, db *sql.DB, notifications store.NotificationStore) *edgeHealthMonitor {
	return &edgeHealthMonitor{
		store:         health,
		db:            db,
		notifications: notifications,
		now:           time.Now,
		started:       time.Now(),
		lastWrite:     map[int64]time.Time{},
	}
}

func startEdgeHealth(ctx context.Context, db *sql.DB, notifications store.NotificationStore) {
	if db == nil {
		return
	}
	health := store.NewEdgeHealthStore(db)
	if err := health.EnsureSchema(ctx); err != nil {
		log.Printf("[edge-health] schema: %v (edge offline alerts are off)", err)
		return
	}
	m := newEdgeHealthMonitor(health, db, withWebhookNotifications(notifications))
	panelEdgeHealth = m
	go func() {
		t := time.NewTicker(edgeHealthTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				m.check(ctx)
			}
		}
	}()
}

// seen records a report from the edge. Writes are throttled per edge.
func (m *edgeHealthMonitor) seen(serverID int64) {
	if m == nil || serverID <= 0 {
		return
	}
	now := m.now()
	m.mu.Lock()
	if last, ok := m.lastWrite[serverID]; ok && now.Sub(last) < edgeSeenWriteEvery {
		m.mu.Unlock()
		return
	}
	m.lastWrite[serverID] = now
	m.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := m.store.Touch(ctx, serverID, now); err != nil {
			log.Printf("[edge-health] touch server=%d: %v", serverID, err)
			m.mu.Lock()
			delete(m.lastWrite, serverID)
			m.mu.Unlock()
		}
	}()
}

// check moves edges between online and offline and raises the alarms.
func (m *edgeHealthMonitor) check(ctx context.Context) {
	edges, err := m.store.List(ctx)
	if err != nil {
		log.Printf("[edge-health] list: %v", err)
		return
	}
	now := m.now()
	inGrace := now.Sub(m.started) < edgeHealthBootGrace
	for _, e := range edges {
		silent := now.Sub(e.LastSeen)
		switch {
		case e.State != store.EdgeHealthOffline && silent >= edgeOfflineAfter && !inGrace:
			since := e.LastSeen
			if err := m.store.SetState(ctx, e.ServerID, store.EdgeHealthOffline, since); err != nil {
				log.Printf("[edge-health] set offline server=%d: %v", e.ServerID, err)
				continue
			}
			log.Printf("[edge-health] edge %d (%s) offline: last report %s ago", e.ServerID, e.ServerName, silent.Round(time.Second))
			m.notify(ctx, e, since, false, now)
		case e.State == store.EdgeHealthOffline && silent < edgeOfflineAfter:
			if err := m.store.SetState(ctx, e.ServerID, store.EdgeHealthOnline, e.LastSeen); err != nil {
				log.Printf("[edge-health] set online server=%d: %v", e.ServerID, err)
				continue
			}
			log.Printf("[edge-health] edge %d (%s) back online after %s", e.ServerID, e.ServerName, e.LastSeen.Sub(e.StateSince).Round(time.Second))
			m.notify(ctx, e, e.StateSince, true, now)
		}
	}
}

// notify raises (or resolves) one alarm per outage; the outage start keys it.
func (m *edgeHealthMonitor) notify(ctx context.Context, e store.EdgeHealth, outageStart time.Time, recovered bool, now time.Time) {
	if m.notifications == nil {
		return
	}
	users, err := edgeAlertRecipients(ctx, m.db, e.ServerID)
	if err != nil {
		log.Printf("[edge-health] recipients server=%d: %v", e.ServerID, err)
		return
	}
	name := e.ServerName
	if name == "" {
		name = fmt.Sprintf("edge %d", e.ServerID)
	}
	input := store.NotificationInput{
		EventKey:   fmt.Sprintf("edge-offline-%d-%d", e.ServerID, outageStart.Unix()),
		Kind:       edgeHealthNotifyKind,
		ServerName: name,
		At:         now.UTC(),
	}
	serverID := e.ServerID
	input.ServerID = &serverID
	if recovered {
		input.Severity = "info"
		input.Status = "ended"
		input.Title = fmt.Sprintf("Edge back online: %s", name)
		input.Body = fmt.Sprintf("%s is reporting again after %s without reports.", name, formatOutage(e.LastSeen.Sub(outageStart)))
	} else {
		input.Severity = "critical"
		input.Status = "ongoing"
		input.Title = fmt.Sprintf("Edge offline: %s", name)
		input.Body = fmt.Sprintf("No report from %s since %s UTC. Sites served only by this edge may be down. Check that the host is up and Angelos is running.",
			name, outageStart.UTC().Format("15:04"))
	}
	for _, uid := range users {
		if _, err := m.notifications.Upsert(ctx, uid, input); err != nil {
			log.Printf("[edge-health] notify user=%d server=%d: %v", uid, e.ServerID, err)
		}
	}
}

func formatOutage(d time.Duration) string {
	if d < time.Minute {
		return "less than a minute"
	}
	if d < time.Hour {
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	h := int(d.Hours())
	if h < 48 {
		return fmt.Sprintf("%d h %d min", h, int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d days", h/24)
}

// edgeSeenServers marks an edge seen whenever its token authenticates a report.
type edgeSeenServers struct {
	store.ServerStore
}

func withEdgeSeen(inner store.ServerStore) store.ServerStore {
	if inner == nil {
		return nil
	}
	return edgeSeenServers{ServerStore: inner}
}

func (s edgeSeenServers) GetByToken(ctx context.Context, token string) (store.Server, error) {
	server, err := s.ServerStore.GetByToken(ctx, token)
	if err == nil {
		panelEdgeHealth.seen(server.ID)
	}
	return server, err
}
