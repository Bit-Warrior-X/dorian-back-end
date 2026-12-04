package api

import (
	"testing"

	"vue-project-backend/internal/store"
)

func TestNormalizeL7IncidentClocksRepairsCollapsedEnd(t *testing.T) {
	start := int64(1796033067)
	end := start
	incident := &store.L7AttackIncident{
		StartedAt: start,
		EndedAt:   &end,
		UpdatedAt: start + 71,
		Duration:  1,
		Timeline: []map[string]any{
			{"t": float64(start - 7), "requests": float64(305)},
			{"t": float64(start + 3), "requests": float64(0)},
			{"t": float64(start + 63), "requests": float64(0)},
		},
	}
	normalizeL7IncidentClocks(incident)
	// Prefer the later of updated_at and last timeline bucket end.
	wantEnd := start + 73 // timeline last (start+63) + 10s bucket
	if incident.EndedAt == nil || *incident.EndedAt != wantEnd {
		t.Fatalf("ended=%v want %d", incident.EndedAt, wantEnd)
	}
	if incident.Duration != 73 {
		t.Fatalf("duration=%d want 73", incident.Duration)
	}
}

func TestNormalizeL7IncidentClocksKeepsValidWindow(t *testing.T) {
	start := int64(1000)
	end := int64(1094)
	incident := &store.L7AttackIncident{
		StartedAt: start,
		EndedAt:   &end,
		UpdatedAt: 1100,
		Duration:  94,
	}
	normalizeL7IncidentClocks(incident)
	if *incident.EndedAt != 1094 {
		t.Fatalf("ended=%d want 1094", *incident.EndedAt)
	}
	if incident.Duration != 94 {
		t.Fatalf("duration=%d want 94", incident.Duration)
	}
}

func TestDownsampleDropSeriesKeepsEnds(t *testing.T) {
	drops := make([]attackDropPoint, 1000)
	for i := range drops {
		drops[i] = attackDropPoint{Timestamp: string(rune('a' + (i % 26))), Blocked: int64(i)}
	}
	got := downsampleDropSeries(drops, 480)
	if len(got) != 480 {
		t.Fatalf("len=%d want 480", len(got))
	}
	if got[0].Blocked != 0 || got[len(got)-1].Blocked != 999 {
		t.Fatalf("ends: first=%d last=%d", got[0].Blocked, got[len(got)-1].Blocked)
	}
	if len(downsampleDropSeries(drops[:10], 480)) != 10 {
		t.Fatalf("short series should pass through")
	}
}

func TestOverlayAttackTypeWindows(t *testing.T) {
	types := []attackTypeCount{{Type: "SYN", Count: 500}}
	from := []attackTypeCount{{Type: "SYN", Count: 12, StartedAt: "a", EndedAt: "b"}}
	got := overlayAttackTypeWindows(types, from)
	if got[0].Count != 500 || got[0].StartedAt != "a" || got[0].EndedAt != "b" {
		t.Fatalf("got %+v", got[0])
	}
	if empty := overlayAttackTypeWindows(nil, from); len(empty) != 1 || empty[0].Count != 12 {
		t.Fatalf("empty types should use blocks: %+v", empty)
	}
}
