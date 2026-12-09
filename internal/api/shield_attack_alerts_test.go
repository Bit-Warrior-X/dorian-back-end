package api

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "github.com/go-sql-driver/mysql"

	"vue-project-backend/internal/store"
)

func TestAttackStatePhase(t *testing.T) {
	cases := map[string]string{
		"armed rpm=1200 trigger=500 normal=100":            "armed",
		"peak rpm=4000":                                    "peak",
		"ended after 300s peak=4000 rpm (traffic settled)": "ended",
		"attack mode: new IP over 60/10s":                  "",
		"":                                                 "",
	}
	for detail, want := range cases {
		if got := attackStatePhase(detail); got != want {
			t.Errorf("attackStatePhase(%q) = %q, want %q", detail, got, want)
		}
	}
	title, _, severity, status := attackStateAlert("ended", "a.example", "edge1", "ended after 60s")
	if !strings.Contains(title, "ended") || severity != "info" || status != "resolved" {
		t.Errorf("ended alert = %q %q %q", title, severity, status)
	}
	title, _, severity, status = attackStateAlert("armed", "a.example", "", "armed rpm=1")
	if !strings.Contains(title, "Attack mode on") || severity != "critical" || status != "active" {
		t.Errorf("armed alert = %q %q %q", title, severity, status)
	}
}

// TestAttackStateAlerts: one alarm per attack for the site owner and each
// active admin, opened on "armed", updated on "peak", resolved on "ended";
// a second attack gets its own alarm. Needs a throwaway database with
// schema.sql loaded (DORIAN_TEST_MYSQL_DSN); run with -p 1, since store
// package tests clean the same tables.
func TestAttackStateAlerts(t *testing.T) {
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
	if err := store.NewNotificationStore(db).EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	decisions := store.NewShieldDecisionStore(db)
	if err := decisions.EnsureSchema(ctx); err != nil {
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
	siteID := exec(`INSERT INTO sites (domain) VALUES ('attack-alert.example')`)
	owner := exec(`INSERT INTO users (name, email, role, status) VALUES ('o', 'owner@attack-alert.example', 'User', 'Active')`)
	other := exec(`INSERT INTO users (name, email, role, status) VALUES ('x', 'other@attack-alert.example', 'User', 'Active')`)
	admin := exec(`INSERT INTO users (name, email, role, status) VALUES ('a', 'admin@attack-alert.example', 'Admin', 'Active')`)
	blocked := exec(`INSERT INTO users (name, email, role, status) VALUES ('b', 'blocked@attack-alert.example', 'Admin', 'Block')`)
	exec(`INSERT INTO licenses (user_id, scope, target_id, layer, kind, current_period_end) VALUES (?, 'site', ?, 'l7', 'site', NOW() + INTERVAL 30 DAY)`, owner, siteID)
	defer func() {
		db.ExecContext(ctx, `DELETE FROM licenses WHERE scope = 'site' AND target_id = ?`, siteID)
		db.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, siteID)
		for _, u := range []int64{owner, other, admin, blocked} {
			db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, u)
		}
	}()

	alerts := newAttackStateAlerts(db, store.NewSiteStore(db, nil))
	server := store.Server{ID: 77, Name: "edge-a"}
	report := func(detail string) {
		t.Helper()
		d, err := decisions.Create(ctx, server.ID, store.ShieldDecisionInput{
			SiteID: siteID, IP: "203.0.113.9", Decision: shieldDecisionAttackState, Detail: detail,
		})
		if err != nil {
			t.Fatal(err)
		}
		alerts.notify(ctx, server, d)
	}
	type row struct {
		key, title, status string
	}
	alarms := func(user int64) []row {
		t.Helper()
		rows, err := db.QueryContext(ctx, `SELECT event_key, title, status FROM panel_notifications WHERE user_id = ? AND kind = 'attack' ORDER BY id`, user)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.key, &r.title, &r.status); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}

	report("armed rpm=1200 trigger=500 normal=100")
	report("peak rpm=4000")
	for _, u := range []int64{owner, admin} {
		got := alarms(u)
		if len(got) != 1 || got[0].status != "active" || !strings.Contains(got[0].title, "attack-alert.example") {
			t.Fatalf("user %d after armed+peak: %+v", u, got)
		}
	}
	if got := alarms(other); len(got) != 0 {
		t.Fatalf("user without the site got alarms: %+v", got)
	}
	if got := alarms(blocked); len(got) != 0 {
		t.Fatalf("blocked admin got alarms: %+v", got)
	}
	report("ended after 300s peak=4000 rpm (traffic settled)")
	got := alarms(owner)
	if len(got) != 1 || got[0].status != "resolved" || !strings.Contains(got[0].title, "ended") {
		t.Fatalf("after ended: %+v", got)
	}
	report("armed rpm=900 trigger=500 normal=100")
	got = alarms(owner)
	if len(got) != 2 || got[1].status != "active" || got[1].key == got[0].key {
		t.Fatalf("second attack: %+v", got)
	}
}
