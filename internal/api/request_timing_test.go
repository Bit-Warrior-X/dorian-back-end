package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSlowRequestBreakdown(t *testing.T) {
	var gotTiming *requestTiming
	inner := markHandlerStart(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTiming, _ = r.Context().Value(requestTimingKey{}).(*requestTiming)
	}))
	req, timing := withRequestTiming(httptest.NewRequest(http.MethodGet, "/x", nil))
	inner.ServeHTTP(httptest.NewRecorder(), req)
	if gotTiming != timing || timing.handlerStart.IsZero() {
		t.Fatal("handler start not recorded")
	}

	start := time.Unix(1000, 0)
	timing.handlerStart = start.Add(200 * time.Millisecond)

	fast := map[string]any{}
	addSlowRequestBreakdown(fast, start, start.Add(400*time.Millisecond), timing, 0, 0)
	if len(fast) != 0 {
		t.Fatalf("fast request got fields %v", fast)
	}

	slow := map[string]any{}
	addSlowRequestBreakdown(slow, start, start.Add(900*time.Millisecond), timing, 0, 0)
	if slow["pre_handler_ms"] != int64(200) || slow["handler_ms"] != int64(700) {
		t.Fatalf("slow fields = %v", slow)
	}
}
