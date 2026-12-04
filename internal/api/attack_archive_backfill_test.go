package api

import (
	"strings"
	"testing"
	"time"

	"vue-project-backend/internal/remotesvc"
	"vue-project-backend/internal/store"
)

func TestAttackArchiveBoundsPrefersReqIDClock(t *testing.T) {
	archive := remotesvc.SpartaAttackArchiveSummary{
		ReqID:    "1883284568014849",
		Started:  time.Date(2026, 11, 30, 12, 2, 3, 0, time.UTC),
		Duration: 11 * time.Second,
	}
	start, end := attackArchiveBounds(archive)
	if want := time.Date(2026, 11, 30, 12, 2, 3, 0, time.UTC); !start.Equal(want) {
		t.Fatalf("start = %s, want %s", start, want)
	}
	if got := end.Sub(start); got != 11*time.Second {
		t.Fatalf("duration = %s", got)
	}
}

func TestSpartaProtectionEventMatchesVectorLabels(t *testing.T) {
	if got := spartaProtectionEvent("rst", "START"); got != "EVENT_TCP_RST_ATTACK_PROTECION_MODE_START" {
		t.Fatalf("got %q", got)
	}
	if got := spartaProtectionEvent("UDP", "END"); got != "EVENT_UDP_ATTACK_PROTECION_MODE_END" {
		t.Fatalf("got %q", got)
	}
}

func TestReqIDStartTimeDecodesEdgeClock(t *testing.T) {
	got, ok := store.ReqIDStartTime("1883277169262594")
	if !ok {
		t.Fatal("expected a decodable req id")
	}
	if want := time.Date(2026, 11, 30, 10, 4, 27, 0, time.UTC); !got.Equal(want) {
		t.Fatalf("got %s, want %s", got, want)
	}
	if _, ok := store.ReqIDStartTime("event:12"); ok {
		t.Fatal("event ids must not decode")
	}
}

func TestFormatAccessLogLineReadable(t *testing.T) {
	raw := `{"msec":"1796033067.297","client_ip":"34.77.244.113","country_iso":"BE","method":"GET","scheme":"https","host":"test1.dorian.center","uri":"/","protocol":"HTTP/2.0","status":"503","request_time":"0.004","blocked":"1","rule_type":"shield-maintenance","user_agent":"curl/8"}`
	got := formatAccessLogLine(raw)
	for _, want := range []string{"ALERT", "34.77.244.113 (BE)", "GET https://test1.dorian.center/ HTTP/2.0", "→ 503", "blocked:shield-maintenance", "UA: curl/8"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q missing %q", got, want)
		}
	}
}

func TestBuildPanelAttackLogIncludesEvents(t *testing.T) {
	target := attackLogTarget{period: store.SecurityEventPeriod{
		ReqID: "1882273366409219", Layer: "L4", Title: "TCP ACK flood", Status: "ended",
		StartedAt: "2026-11-19T08:09:26Z", EndedAt: "2026-11-19T08:09:36Z",
		Events: []store.SecurityEvent{
			{Command: "report_attack", Data: "attack_stop", Description: "L4 DDOS Attack has stopped.", CreatedAt: "2026-11-19T08:09:36Z"},
			{Command: "report_attack", Data: "attack_start", Description: "L4 DDOS Attack has started.", CreatedAt: "2026-11-19T08:09:26Z"},
		},
	}}
	lines := buildPanelAttackLog(target)
	var body []string
	for _, line := range lines {
		body = append(body, line.Text)
	}
	joined := strings.Join(body, "\n")
	if !strings.Contains(joined, "Duration : 10s") {
		t.Fatalf("missing duration:\n%s", joined)
	}
	start := strings.Index(joined, "has started")
	stop := strings.Index(joined, "has stopped")
	if start < 0 || stop < 0 || start > stop {
		t.Fatalf("events not in time order:\n%s", joined)
	}
}
