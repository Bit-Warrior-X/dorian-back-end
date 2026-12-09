package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"vue-project-backend/internal/store"
)

type listOnlyDecisions struct {
	store.ShieldDecisionStore
	rows []store.ShieldDecision
}

func (s listOnlyDecisions) List(context.Context, int64, store.ShieldDecisionFilter) ([]store.ShieldDecision, error) {
	return s.rows, nil
}

func TestSiteAttackArmed(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	row := func(server int64, ago time.Duration, detail string) store.ShieldDecision {
		return store.ShieldDecision{ServerID: server, Decision: shieldDecisionAttackState, Detail: detail, CreatedAt: now.Add(-ago)}
	}
	names := map[int64]string{1: "edge-a", 2: "edge-b"}
	cases := []struct {
		name  string
		rows  []store.ShieldDecision // newest first, as List returns them
		armed bool
		since time.Duration
		edges string
	}{
		{"no reports", nil, false, 0, ""},
		{"armed", []store.ShieldDecision{row(1, 5*time.Minute, "armed rpm=900")}, true, 5 * time.Minute, "edge-a"},
		{"peak after armed keeps armed start", []store.ShieldDecision{
			row(1, 2*time.Minute, "peak rpm=4000"), row(1, 10*time.Minute, "armed rpm=900"),
		}, true, 10 * time.Minute, "edge-a"},
		{"ended", []store.ShieldDecision{row(1, time.Minute, "ended after 600s"), row(1, 11*time.Minute, "armed rpm=900")}, false, 0, ""},
		{"second run starts at its own armed", []store.ShieldDecision{
			row(1, time.Minute, "armed rpm=800"), row(1, 20*time.Minute, "ended after 60s"), row(1, 22*time.Minute, "armed rpm=900"),
		}, true, time.Minute, "edge-a"},
		{"two edges, earliest start", []store.ShieldDecision{
			row(2, time.Minute, "armed rpm=1"), row(1, 30*time.Minute, "armed rpm=1"),
		}, true, 30 * time.Minute, "edge-a, edge-b"},
		{"stale armed without end", []store.ShieldDecision{row(1, 4*time.Hour, "armed rpm=900")}, false, 0, ""},
		{"armed run whose start fell out of the list", []store.ShieldDecision{row(1, time.Minute, "peak rpm=9")}, false, 0, ""},
	}
	for _, tc := range cases {
		got := siteAttackArmed(context.Background(), listOnlyDecisions{rows: tc.rows}, 7, names, now)
		if (got != nil) != tc.armed {
			t.Errorf("%s: armed = %v, want %v", tc.name, got != nil, tc.armed)
			continue
		}
		if got == nil {
			continue
		}
		if !got.Since.Equal(now.Add(-tc.since)) || strings.Join(got.Edges, ", ") != tc.edges {
			t.Errorf("%s: since %v edges %v", tc.name, now.Sub(got.Since), got.Edges)
		}
	}

	chip := withAttackArmed(store.ShieldLayerChip{State: "ok", Detail: "Auto"}, store.ShieldSettings{AttackMode: "auto"},
		&armedAttack{Since: now.Add(-time.Hour), Edges: []string{"edge-a"}})
	if chip.State != "warn" || !strings.Contains(chip.Detail, "Armed now · since 11:00 UTC on edge-a") {
		t.Errorf("armed chip = %+v", chip)
	}
	off := withAttackArmed(store.ShieldLayerChip{State: "off", Detail: "Off"}, store.ShieldSettings{AttackMode: "off"},
		&armedAttack{Since: now, Edges: []string{"edge-a"}})
	if off.State != "off" {
		t.Errorf("mode off must not show armed: %+v", off)
	}
}
