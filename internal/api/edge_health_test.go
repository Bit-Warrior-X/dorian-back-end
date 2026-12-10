package api

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	"vue-project-backend/internal/store"
)

// TestEdgeHealthMonitor: an edge that stops reporting goes offline after
// edgeOfflineAfter (never during the boot grace), raises one alarm per outage
// for the edge's user, and its next report resolves that alarm. Needs
// DORIAN_TEST_MYSQL_DSN with schema.sql loaded; run with -p 1.
func TestEdgeHealthMonitor(t *testing.T) {
	dsn := os.Getenv("DORIAN_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("set DORIAN_TEST_MYSQL_DSN to a throwaway database with schema.sql loaded")
	}
	ctx := context.Background()
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	notifications := store.NewNotificationStore(db)
	if err := notifications.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	health := store.NewEdgeHealthStore(db)
	if err := health.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) int64 {
		t.Helper()
		res, err := db.ExecContext(ctx, q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	owner := exec(`INSERT INTO users (name, email, role, status) VALUES ('o', 'owner@edge-health.example', 'User', 'Active')`)
	serverID := exec(`INSERT INTO servers (name, ip, license_type) VALUES ('eh-edge', '203.0.113.88', 'unified')`)
	exec(`INSERT INTO server_users (server_id, user_id) VALUES (?, ?)`, serverID, owner)
	defer func() {
		bg := context.Background()
		db.ExecContext(bg, `DELETE FROM panel_notifications WHERE user_id = ?`, owner)
		db.ExecContext(bg, `DELETE FROM edge_health WHERE server_id = ?`, serverID)
		db.ExecContext(bg, `DELETE FROM server_users WHERE server_id = ?`, serverID)
		db.ExecContext(bg, `DELETE FROM servers WHERE id = ?`, serverID)
		db.ExecContext(bg, `DELETE FROM users WHERE id = ?`, owner)
	}()

	// Second precision, like DATETIME.
	now := time.Now().UTC().Truncate(time.Second)
	m := newEdgeHealthMonitor(health, db, notifications)
	m.now = func() time.Time { return now }
	m.started = now

	ownerAlarms := func() []store.PanelNotification {
		t.Helper()
		items, err := notifications.ListActive(ctx, owner, 50)
		if err != nil {
			t.Fatal(err)
		}
		var out []store.PanelNotification
		for _, n := range items {
			if n.Kind == edgeHealthNotifyKind {
				out = append(out, n)
			}
		}
		return out
	}
	stateOf := func() store.EdgeHealth {
		t.Helper()
		list, err := health.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range list {
			if h.ServerID == serverID {
				return h
			}
		}
		t.Fatalf("edge %d not in edge_health", serverID)
		return store.EdgeHealth{}
	}

	if err := health.Touch(ctx, serverID, now); err != nil {
		t.Fatal(err)
	}

	// Silent for 6 min but still inside the boot grace: no change.
	now = now.Add(6 * time.Minute)
	m.started = now.Add(-time.Minute)
	m.check(ctx)
	if s := stateOf(); s.State != store.EdgeHealthOnline || len(ownerAlarms()) != 0 {
		t.Fatalf("changed during boot grace: %+v", s)
	}

	// After the grace: offline, one alarm.
	m.started = now.Add(-10 * time.Minute)
	m.check(ctx)
	m.check(ctx)
	if s := stateOf(); s.State != store.EdgeHealthOffline {
		t.Fatalf("state = %s, want offline", s.State)
	}
	alarms := ownerAlarms()
	if len(alarms) != 1 || alarms[0].Status != "ongoing" || alarms[0].Title != "Edge offline: eh-edge" {
		t.Fatalf("alarms = %+v", alarms)
	}

	// A report brings it back; the same alarm is resolved.
	now = now.Add(2 * time.Minute)
	if err := health.Touch(ctx, serverID, now); err != nil {
		t.Fatal(err)
	}
	m.check(ctx)
	if s := stateOf(); s.State != store.EdgeHealthOnline {
		t.Fatalf("state = %s, want online", s.State)
	}
	alarms = ownerAlarms()
	if len(alarms) != 1 || alarms[0].Status != "ended" || alarms[0].Title != "Edge back online: eh-edge" {
		t.Fatalf("alarms after recovery = %+v", alarms)
	}

	// A second outage is a second alarm.
	now = now.Add(7 * time.Minute)
	m.check(ctx)
	if n := len(ownerAlarms()); n != 2 {
		t.Fatalf("alarms after second outage = %d, want 2", n)
	}

	// seen() throttles writes per edge.
	m.lastWrite = map[int64]time.Time{}
	m.seen(serverID)
	m.seen(serverID)
	m.mu.Lock()
	n := len(m.lastWrite)
	m.mu.Unlock()
	if n != 1 {
		t.Fatalf("lastWrite entries = %d", n)
	}
}

func TestFormatOutage(t *testing.T) {
	cases := map[time.Duration]string{
		30 * time.Second:            "less than a minute",
		12 * time.Minute:            "12 min",
		3*time.Hour + 5*time.Minute: "3 h 5 min",
		72 * time.Hour:              "3 days",
	}
	for d, want := range cases {
		if got := formatOutage(d); got != want {
			t.Errorf("formatOutage(%s) = %q, want %q", d, got, want)
		}
	}
}
