package remotesvc

import (
	"strings"
	"testing"
	"time"
)

func TestParseSpartaAttackArchiveListUsesEdgeOffset(t *testing.T) {
	raw := "WINDOW_TZ +0100\n" +
		"ARCH\t/usr/local/share/dorian/sparta/logs/attacks/20261130-130203-req_1883284568014849.log\t2026-11-30 13:02:03\t2026-11-30 13:02:14\t11 s\tRST\t1796038934\n" +
		"ARCH\t/usr/local/share/dorian/sparta/logs/attacks/20261130-195930-req_1883310831697922.log\t2026-11-30 19:59:30\t\t\tRST+SYN\t1796063970\n" +
		"ARCH\t/tmp/not-an-archive.log\t\t\t\t\t0\n"
	got := parseSpartaAttackArchiveList(raw)
	if len(got) != 2 {
		t.Fatalf("got %d archives, want 2", len(got))
	}
	first := got[0]
	if first.ReqID != "1883284568014849" {
		t.Fatalf("req id = %q", first.ReqID)
	}
	if want := time.Date(2026, 11, 30, 12, 2, 3, 0, time.UTC); !first.Started.Equal(want) {
		t.Fatalf("started = %s, want %s", first.Started, want)
	}
	if first.Duration != 11*time.Second {
		t.Fatalf("duration = %s", first.Duration)
	}
	if strings.Join(first.Classes, ",") != "RST" {
		t.Fatalf("classes = %v", first.Classes)
	}
	if !got[1].Ended.IsZero() || strings.Join(got[1].Classes, ",") != "RST,SYN" {
		t.Fatalf("open archive parsed as %+v", got[1])
	}
}

func TestParseEdgeWindowLogPageSparta(t *testing.T) {
	raw := "WINDOW_TZ +0100\n" +
		"WINDOW_FILES /usr/local/share/dorian/sparta/logs/sparta-20261130-13.log\n" +
		"WINDOW_TOTAL 3\n" +
		"| [2026-11-30 13:02:03]   CRITIC  DETECT RST flood protection START\n" +
		"| [2026-11-30 13:02:04]   SYN:    5/5     ACK:   11/11\n"
	page := parseEdgeWindowLogPage(EdgeWindowLogSparta, raw, 0, 2)
	if page.Total != 3 || len(page.Lines) != 2 || !page.HasMore {
		t.Fatalf("page = %+v", page)
	}
	if want := time.Date(2026, 11, 30, 12, 2, 3, 0, time.UTC); !page.Lines[0].Time.Equal(want) {
		t.Fatalf("line time = %s, want %s", page.Lines[0].Time, want)
	}
	if page.FileLabel() != "sparta-20261130-13.log" {
		t.Fatalf("file label = %q", page.FileLabel())
	}
}

func TestParseEdgeWindowLogPageAthensUsesMsec(t *testing.T) {
	raw := "WINDOW_TZ +0100\nWINDOW_FILES /a/access-2026-11-30T11.ndjson\nWINDOW_TOTAL 1\n" +
		`| {"msec":"1796033067.297","client_ip":"34.77.244.113","status":"503","blocked":"1"}` + "\n"
	page := parseEdgeWindowLogPage(EdgeWindowLogAthens, raw, 0, 50)
	if len(page.Lines) != 1 || page.HasMore {
		t.Fatalf("page = %+v", page)
	}
	if want := time.Unix(1796033067, 297*int64(time.Millisecond)).UTC(); !page.Lines[0].Time.Equal(want) {
		t.Fatalf("line time = %s, want %s", page.Lines[0].Time, want)
	}
}

func TestEdgeWindowFilterScriptRejectsUnknownKind(t *testing.T) {
	now := time.Now()
	if _, err := edgeWindowFilterScript("nope", now, now.Add(time.Minute)); err == nil {
		t.Fatal("expected error for unknown kind")
	}
	script, err := edgeWindowFilterScript(EdgeWindowLogSparta, now, now.Add(10*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "window_lines()") {
		t.Fatalf("script missing window_lines: %s", script)
	}
}
