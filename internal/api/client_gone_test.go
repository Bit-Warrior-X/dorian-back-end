package api

import (
	"bufio"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// captureStderr runs fn with os.Stderr redirected and returns the JSON log
// lines it wrote.
func captureStderr(t *testing.T, fn func()) []map[string]any {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	log.SetOutput(w)
	fn()
	os.Stderr = old
	log.SetOutput(old)
	_ = w.Close()
	var out []map[string]any
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal([]byte(sc.Text()), &m) == nil {
			out = append(out, m)
		} else {
			// Plain std log line (the 5xx bridge).
			out = append(out, map[string]any{"msg": sc.Text()})
		}
	}
	return out
}

func failingHandler() http.Handler {
	return withRequestLogging(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusInternalServerError, "failed to load bandwidth stats")
	}))
}

func levelsByEvent(lines []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, l := range lines {
		if ev, _ := l["event"].(string); ev != "" {
			out[ev] = l
		}
	}
	return out
}

func TestErrorAfterClientLeftIsNotLoggedAsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the browser navigated away; the handler's queries were cancelled
	req := httptest.NewRequest(http.MethodGet, "/analytics/series/nic-rx-bandwidth", nil).WithContext(ctx)
	lines := captureStderr(t, func() { failingHandler().ServeHTTP(httptest.NewRecorder(), req) })
	ev := levelsByEvent(lines)
	for _, name := range []string{"http_error_response", "http_request"} {
		l := ev[name]
		if l == nil || l["level"] != "info" || l["client_gone"] != true {
			t.Fatalf("%s: %v (all: %v)", name, l, lines)
		}
	}
	for _, l := range lines {
		if msg, _ := l["msg"].(string); strings.Contains(msg, "error response status=500") {
			t.Fatalf("std log bridge still reports an error: %v", l)
		}
	}
}

func TestRealServerErrorStillLoggedAsError(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/analytics/series/nic-rx-bandwidth", nil)
	rec := httptest.NewRecorder()
	lines := captureStderr(t, func() { failingHandler().ServeHTTP(rec, req) })
	ev := levelsByEvent(lines)
	for _, name := range []string{"http_error_response", "http_request"} {
		l := ev[name]
		if l == nil || l["level"] != "error" || l["client_gone"] != nil {
			t.Fatalf("%s: %v", name, l)
		}
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d", rec.Code)
	}
}

// Error responses written outside the logging middleware keep their level.
func TestWriteErrorWithoutRecorder(t *testing.T) {
	lines := captureStderr(t, func() { writeError(httptest.NewRecorder(), http.StatusBadGateway, "edge down") })
	if l := levelsByEvent(lines)["http_error_response"]; l == nil || l["level"] != "error" {
		t.Fatalf("%v", lines)
	}
}

// Mutating requests go through the audit middleware, which wraps the
// recorder again; clientGone must still see the cancelled request.
func TestClientGoneThroughAuditRecorder(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := &statusRecorder{ResponseWriter: httptest.NewRecorder(), ctx: ctx}
	if !clientGone(&auditRecorder{ResponseWriter: rec}) {
		t.Fatal("audit-wrapped recorder: client gone not seen")
	}
	live := &statusRecorder{ResponseWriter: httptest.NewRecorder(), ctx: context.Background()}
	if clientGone(&auditRecorder{ResponseWriter: live}) {
		t.Fatal("live request reported gone")
	}
	if clientGone(httptest.NewRecorder()) {
		t.Fatal("plain writer reported gone")
	}
}
