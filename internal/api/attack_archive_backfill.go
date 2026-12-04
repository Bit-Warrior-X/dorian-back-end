package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"vue-project-backend/internal/applog"
	"vue-project-backend/internal/remotesvc"
	"vue-project-backend/internal/store"
)

const (
	attackArchiveBackfillEvery   = 3 * time.Minute
	attackArchiveBackfillDelay   = 20 * time.Second
	attackArchiveBackfillTimeout = 30 * time.Second
	attackArchiveOpenGrace       = 10 * time.Minute
	attackArchiveBackfillWorkers = 4

	// The edge spool drops undelivered reports after 7 days.
	attackReconcileWindow      = 7 * 24 * time.Hour
	attackReconcileActiveGrace = 2 * time.Minute
	attackReconcilePageSize    = 500
	attackReconcileMaxPages    = 10
)

// startAttackArchiveBackfill imports attacks whose reports never reached the
// panel. Edges with GET /API/attacks are reconciled for L4 and L7; older edges
// fall back to reading Sparta's per-attack archive headers over SSH (L4 only).
func startAttackArchiveBackfill(ctx context.Context, servers store.ServerStore, securityEvents store.SecurityEventStore, l7Attacks store.L7AttackStore) {
	if servers == nil || securityEvents == nil {
		return
	}
	go func() {
		timer := time.NewTimer(attackArchiveBackfillDelay)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				backfillAllAttackArchives(ctx, servers, securityEvents, l7Attacks)
				timer.Reset(attackArchiveBackfillEvery)
			}
		}
	}()
}

func backfillAllAttackArchives(ctx context.Context, servers store.ServerStore, securityEvents store.SecurityEventStore, l7Attacks store.L7AttackStore) {
	list, err := servers.ListWithUsers(ctx)
	if err != nil {
		applog.Warnf("api", "attack_archive_backfill", map[string]any{"step": "list_servers", "error": err.Error()})
		return
	}
	sem := make(chan struct{}, attackArchiveBackfillWorkers)
	var wg sync.WaitGroup
	for _, server := range list {
		serverID := server.ID
		if serverID <= 0 {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			runCtx, cancel := context.WithTimeout(ctx, attackArchiveBackfillTimeout)
			defer cancel()
			imported, err := backfillServerAttacks(runCtx, servers, securityEvents, l7Attacks, serverID)
			if err != nil {
				return
			}
			if imported > 0 {
				applog.Infof("api", "attack_archive_backfill", map[string]any{"serverId": serverID, "imported": imported})
			}
		}()
	}
	wg.Wait()
}

func backfillServerAttacks(ctx context.Context, servers store.ServerStore, securityEvents store.SecurityEventStore, l7Attacks store.L7AttackStore, serverID int64) (int, error) {
	view, err := servers.GetView(ctx, serverID)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(view.IP) == "" {
		return 0, nil
	}
	items, err := fetchEdgeAttackList(ctx, view, time.Now().Add(-attackReconcileWindow))
	if errors.Is(err, errEdgeAttackListUnsupported) {
		return backfillServerAttackArchives(ctx, view, securityEvents, serverID)
	}
	if err != nil {
		warnAttackReconcileFailure(serverID, err)
		return 0, err
	}
	imported := 0
	for _, item := range items {
		var (
			ok  bool
			err error
		)
		switch strings.ToUpper(strings.TrimSpace(item.Layer)) {
		case "L4":
			ok, err = reconcileL4Attack(ctx, securityEvents, serverID, item)
		case "L7":
			ok, err = reconcileL7Attack(ctx, securityEvents, l7Attacks, view, item)
		}
		if err != nil {
			applog.Warnf("api", "attack_archive_backfill", map[string]any{"serverId": serverID, "reqId": item.ReqID.String(), "layer": item.Layer, "error": err.Error()})
			continue
		}
		if ok {
			imported++
		}
	}
	return imported, nil
}

// reconcileL4Attack imports an ended edge attack whose attack_stop the panel
// never stored. Events already stored are skipped by their event_id.
func reconcileL4Attack(ctx context.Context, securityEvents store.SecurityEventStore, serverID int64, item edgeAttackItem) (bool, error) {
	reqID := strings.TrimSpace(item.ReqID.String())
	if reqID == "" || item.Status != "ended" || item.StartedAt <= 0 || item.EndedAt == nil {
		return false, nil
	}
	period, err := securityEvents.GetPeriod(ctx, reqID)
	if err == nil && periodHasEvent(period, "attack_stop") {
		return false, nil
	}
	if err != nil && !store.IsNotFound(err) {
		return false, err
	}
	inserted, err := importAttackArchive(ctx, securityEvents, serverID, remotesvc.SpartaAttackArchiveSummary{
		ReqID:   reqID,
		Started: time.Unix(item.StartedAt, 0).UTC(),
		Ended:   time.Unix(*item.EndedAt, 0).UTC(),
		Classes: item.Classes,
	})
	return inserted > 0, err
}

// reconcileL7Attack pulls the full incident from the edge when the panel has
// no row for it, or still shows it active after the edge ended it.
func reconcileL7Attack(ctx context.Context, securityEvents store.SecurityEventStore, l7Attacks store.L7AttackStore, view store.ServerView, item edgeAttackItem) (bool, error) {
	reqID := strings.TrimSpace(item.ReqID.String())
	if l7Attacks == nil || reqID == "" || item.StartedAt <= 0 {
		return false, nil
	}
	ended := item.Status == "ended"
	record, err := l7Attacks.Get(ctx, reqID)
	switch {
	case err == nil:
		if !ended || strings.EqualFold(record.Status, "ended") {
			return false, nil
		}
	case !store.IsNotFound(err):
		return false, err
	case !ended && time.Since(time.Unix(item.StartedAt, 0)) < attackReconcileActiveGrace:
		return false, nil
	}

	incident, err := fetchEdgeL7Attack(ctx, view, reqID)
	if err != nil {
		return false, err
	}
	incident.ID = reqID
	data := "attack_update"
	occurredAt := time.Now().UTC()
	if ended {
		data = "attack_stop"
		if item.EndedAt != nil && *item.EndedAt > 0 {
			occurredAt = time.Unix(*item.EndedAt, 0).UTC()
			if incident.EndedAt == nil || *incident.EndedAt <= 0 {
				endedAt := *item.EndedAt
				incident.EndedAt = &endedAt
			}
		}
	}
	normalizeL7IncidentClocks(&incident)
	stored, err := l7Attacks.Upsert(ctx, view.ID, data, incident)
	if err != nil {
		return false, err
	}
	return true, ensureL7AttackSecurityEvents(ctx, securityEvents, view.ID, data, reqID, occurredAt, stored)
}

var (
	attackReconcileWarnMu   sync.Mutex
	attackReconcileWarnedAt = map[int64]time.Time{}
)

// warnAttackReconcileFailure logs an /API/attacks failure at most once an hour
// per edge; the backfill retries every few minutes.
func warnAttackReconcileFailure(serverID int64, err error) {
	attackReconcileWarnMu.Lock()
	last := attackReconcileWarnedAt[serverID]
	due := time.Since(last) >= time.Hour
	if due {
		attackReconcileWarnedAt[serverID] = time.Now()
	}
	attackReconcileWarnMu.Unlock()
	if due {
		applog.Warnf("api", "attack_reconcile_failed", map[string]any{"serverId": serverID, "error": err.Error()})
	}
}

func periodHasEvent(period store.SecurityEventPeriod, data string) bool {
	for _, event := range period.Events {
		if strings.EqualFold(strings.TrimSpace(event.Data), data) {
			return true
		}
	}
	return false
}

// backfillServerAttackArchives is the SSH fallback for edges whose Angelos has
// no /API/attacks yet; it only covers L4.
func backfillServerAttackArchives(ctx context.Context, view store.ServerView, securityEvents store.SecurityEventStore, serverID int64) (int, error) {
	archives, err := remotesvc.ListSpartaAttackArchives(ctx, sshTargetFromView(view))
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	imported := 0
	for _, archive := range archives {
		if archive.Ended.IsZero() && (archive.ModTime.IsZero() || now.Sub(archive.ModTime) < attackArchiveOpenGrace) {
			continue
		}
		if _, err := securityEvents.GetPeriod(ctx, archive.ReqID); err == nil || !store.IsNotFound(err) {
			continue
		}
		inserted, err := importAttackArchive(ctx, securityEvents, serverID, archive)
		if err != nil {
			applog.Warnf("api", "attack_archive_backfill", map[string]any{"serverId": serverID, "reqId": archive.ReqID, "error": err.Error()})
			continue
		}
		if inserted > 0 {
			imported++
		}
	}
	return imported, nil
}

// importAttackArchive writes the same event sequence Angelos would have sent:
// protection START per class, attack_start, protection END, attack_stop.
// It returns how many of those events were not stored yet.
func importAttackArchive(ctx context.Context, securityEvents store.SecurityEventStore, serverID int64, archive remotesvc.SpartaAttackArchiveSummary) (int, error) {
	start, end := attackArchiveBounds(archive)
	if start.IsZero() {
		return 0, nil
	}
	classes := archive.Classes
	if len(classes) == 0 {
		classes = []string{""}
	}
	inserted := 0
	emit := func(at time.Time, payload reportXdpPayload) error {
		title, description, ok := buildSecurityEvent(payload)
		if !ok {
			return nil
		}
		isNew, err := securityEvents.Record(ctx, serverID, title, description, at, securityEventReport(payload))
		if isNew {
			inserted++
		}
		return err
	}
	reqID := flexString(archive.ReqID)
	for _, class := range classes {
		if class == "" {
			continue
		}
		if err := emit(start, reportXdpPayload{Command: "report_protection", Data: spartaProtectionEvent(class, "START"), ReqID: reqID}); err != nil {
			return inserted, err
		}
	}
	if err := emit(start, reportXdpPayload{Command: "report_attack", Data: "attack_start", ReqID: reqID}); err != nil {
		return inserted, err
	}
	for _, class := range classes {
		if class == "" {
			continue
		}
		if err := emit(end, reportXdpPayload{Command: "report_protection", Data: spartaProtectionEvent(class, "END"), ReqID: reqID}); err != nil {
			return inserted, err
		}
	}
	err := emit(end, reportXdpPayload{Command: "report_attack", Data: "attack_stop", ReqID: reqID})
	return inserted, err
}

type edgeAttackItem struct {
	ReqID     flexString `json:"req_id"`
	Layer     string     `json:"layer"`
	Status    string     `json:"status"`
	StartedAt int64      `json:"started_at"`
	EndedAt   *int64     `json:"ended_at"`
	Classes   []string   `json:"classes"`
	Vectors   []string   `json:"vectors"`
}

var errEdgeAttackListUnsupported = errors.New("edge has no /API/attacks")

// fetchEdgeAttackList pages through Angelos GET /API/attacks (oldest first,
// capped per call) from since onward.
func fetchEdgeAttackList(ctx context.Context, server store.ServerView, since time.Time) ([]edgeAttackItem, error) {
	if strings.TrimSpace(server.IP) == "" || strings.TrimSpace(server.Token) == "" {
		return nil, errors.New("missing edge identity")
	}
	seen := map[string]int{}
	items := []edgeAttackItem{}
	cursor := since.Unix()
	for page := 0; page < attackReconcileMaxPages; page++ {
		batch, err := fetchEdgeAttackPage(ctx, server, cursor, attackReconcilePageSize)
		if err != nil {
			return nil, err
		}
		for _, item := range batch {
			key := strings.ToUpper(item.Layer) + ":" + item.ReqID.String()
			if idx, ok := seen[key]; ok {
				items[idx] = item
				continue
			}
			seen[key] = len(items)
			items = append(items, item)
		}
		if len(batch) < attackReconcilePageSize {
			break
		}
		next := batch[len(batch)-1].StartedAt
		if next <= cursor {
			break
		}
		cursor = next
	}
	return items, nil
}

func fetchEdgeAttackPage(ctx context.Context, server store.ServerView, since int64, limit int) ([]edgeAttackItem, error) {
	query := url.Values{}
	query.Set("since", strconv.FormatInt(since, 10))
	query.Set("limit", strconv.Itoa(limit))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l7EdgeURL(server.IP, "/API/attacks")+"?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	signEdgeRequest(req, server.Token, nil, time.Now())
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed:
		return nil, errEdgeAttackListUnsupported
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		if edgeNow, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			if skew := time.Since(edgeNow).Round(time.Second); absDuration(skew) > edgeSignatureMaxAge-time.Minute {
				return nil, fmt.Errorf("edge attacks status %d: panel clock is %s off the edge clock (signatures allow %s)", resp.StatusCode, skew, edgeSignatureMaxAge)
			}
		}
		return nil, fmt.Errorf("edge attacks status %d", resp.StatusCode)
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return nil, fmt.Errorf("edge attacks status %d", resp.StatusCode)
	}
	var payload struct {
		Items []edgeAttackItem `json:"items"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	return payload.Items, nil
}

// attackArchiveBounds prefers the req_id clock (exact UTC second) for the start,
// then the archive duration for the end.
func attackArchiveBounds(archive remotesvc.SpartaAttackArchiveSummary) (time.Time, time.Time) {
	start := archive.Started
	if decoded, ok := store.ReqIDStartTime(archive.ReqID); ok {
		if start.IsZero() || absDuration(decoded.Sub(start)) < time.Hour {
			start = decoded
		}
	}
	if start.IsZero() {
		return time.Time{}, time.Time{}
	}
	end := time.Time{}
	switch {
	case archive.Duration > 0:
		end = start.Add(archive.Duration)
	case !archive.Ended.IsZero():
		end = archive.Ended
	case !archive.ModTime.IsZero():
		end = archive.ModTime
	}
	if end.Before(start) {
		end = start
	}
	return start, end
}

// spartaProtectionEvent mirrors Sparta's event names, including its spelling.
func spartaProtectionEvent(class, phase string) string {
	class = strings.ToUpper(strings.TrimSpace(class))
	switch class {
	case "SYN", "ACK", "RST", "PSH", "FIN", "STOMP", "HANDSHAKE", "SYNACK", "SOCKET":
		return "EVENT_TCP_" + class + "_ATTACK_PROTECION_MODE_" + phase
	default:
		return "EVENT_" + class + "_ATTACK_PROTECION_MODE_" + phase
	}
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
