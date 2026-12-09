package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"vue-project-backend/internal/store"
)

// The shape Angelos actually sends (core/feed_sync.py shield:feeds:health).
func TestShieldFeedsDecodeAngelosHealth(t *testing.T) {
	raw := `{"token":"t","command":"report_edge_configure","shield_feeds":{
		"updated_at":1765274400,"ok":true,
		"spamhaus":{"ok":true,"count":1500,"error":""},
		"firehol":{"ok":false,"count":0,"error":"timeout"},
		"total_cidrs":4810,
		"nft":{"ok":true,"detail":"nft loaded"},
		"tor":{"ok":true,"count":1321,"error":""}}}`
	var payload edgeConfigureReportPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	f := payload.ShieldFeeds
	if f == nil || !f.OK || f.TotalCIDRs.Int64() != 4810 {
		t.Fatalf("feeds=%+v", f)
	}
	counts := f.counts()
	if counts["spamhaus"] != 1500 || counts["tor"] != 1321 {
		t.Fatalf("counts=%v", counts)
	}
	if _, ok := counts["firehol"]; ok {
		t.Fatalf("failed feed should be left out: %v", counts)
	}
	at := parseEdgeFeedTime(f.UpdatedAt.String())
	if at == nil || !at.Equal(time.Unix(1765274400, 0)) {
		t.Fatalf("updated_at=%v", at)
	}
}

func TestParseEdgeFeedTime(t *testing.T) {
	cases := map[string]bool{
		"":                     false,
		"0":                    false,
		"-5":                   false,
		"junk":                 false,
		"Inf":                  false,
		"+Inf":                 false,
		"NaN":                  false,
		"1765274400":           true,
		"1765274400.25":        true,
		"2026-11-26T08:00:00Z": true,
		"2026-11-26 08:00:00":  true,
	}
	for in, want := range cases {
		if got := parseEdgeFeedTime(in) != nil; got != want {
			t.Errorf("%q: parsed=%v want %v", in, got, want)
		}
	}
}

func TestBadIPChipTorAndStale(t *testing.T) {
	fresh := time.Now().Add(-30 * time.Minute)
	chip := badIPChip([]store.ShieldFeedStatus{{
		ServerID: 1, OK: true, TotalCIDRs: 4810, UpdatedAt: &fresh,
		Feeds: map[string]int{"spamhaus": 1500, "tor": 1321},
	}})
	if chip.State != "ok" || !strings.Contains(chip.Detail, "1321 Tor exits") {
		t.Fatalf("fresh chip: %+v", chip)
	}
	old := time.Now().Add(-5 * time.Hour)
	chip = badIPChip([]store.ShieldFeedStatus{{
		ServerID: 1, OK: true, TotalCIDRs: 4810, UpdatedAt: &old,
	}})
	if chip.State != "warn" || !strings.Contains(chip.Detail, "last sync 5h0m0s ago") {
		t.Fatalf("stale chip: %+v", chip)
	}
	// The newest edge decides: one fresh edge keeps the chip ok.
	chip = badIPChip([]store.ShieldFeedStatus{
		{ServerID: 1, OK: true, TotalCIDRs: 10, UpdatedAt: &old},
		{ServerID: 2, OK: true, TotalCIDRs: 10, UpdatedAt: &fresh},
	})
	if chip.State != "ok" {
		t.Fatalf("mixed chip: %+v", chip)
	}
}

// An ok edge whose sync stopped is stale even when a failing edge synced
// recently.
func TestBadIPChipStaleOKEdgeWithFreshFailingEdge(t *testing.T) {
	old := time.Now().Add(-5 * time.Hour)
	fresh := time.Now().Add(-10 * time.Minute)
	chip := badIPChip([]store.ShieldFeedStatus{
		{ServerID: 1, OK: true, TotalCIDRs: 4810, UpdatedAt: &old},
		{ServerID: 2, OK: false, UpdatedAt: &fresh},
	})
	if chip.State != "warn" || !strings.Contains(chip.Detail, "last sync") {
		t.Fatalf("chip: %+v", chip)
	}
}
