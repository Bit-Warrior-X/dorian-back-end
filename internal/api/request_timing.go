package api

import (
	"context"
	"database/sql"
	"net/http"
	"time"
)

// Slow requests get a breakdown in the request log, so a handler whose SQL is
// fast but whose response is slow shows where the time went: middleware
// (auth, viewer scope, audit, license guard) or the handler, and whether
// requests were queuing for a DB connection meanwhile.
const slowRequestBreakdown = 500 * time.Millisecond

type requestTiming struct {
	handlerStart time.Time
}

type requestTimingKey struct{}

// panelPoolStats reads the panel DB pool; nil until the router sets it.
var panelPoolStats func() sql.DBStats

func withRequestTiming(r *http.Request) (*http.Request, *requestTiming) {
	t := &requestTiming{}
	return r.WithContext(context.WithValue(r.Context(), requestTimingKey{}, t)), t
}

// markHandlerStart wraps the mux, inside every other middleware.
func markHandlerStart(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if t, ok := r.Context().Value(requestTimingKey{}).(*requestTiming); ok {
			t.handlerStart = time.Now()
		}
		next.ServeHTTP(w, r)
	})
}

func poolSnapshot() (int64, time.Duration) {
	if panelPoolStats == nil {
		return 0, 0
	}
	s := panelPoolStats()
	return s.WaitCount, s.WaitDuration
}

// addSlowRequestBreakdown adds the timing fields for a slow request.
func addSlowRequestBreakdown(fields map[string]any, start, end time.Time, t *requestTiming, waits0 int64, wait0 time.Duration) {
	if end.Sub(start) < slowRequestBreakdown {
		return
	}
	if !t.handlerStart.IsZero() {
		fields["pre_handler_ms"] = t.handlerStart.Sub(start).Milliseconds()
		fields["handler_ms"] = end.Sub(t.handlerStart).Milliseconds()
	}
	if panelPoolStats != nil {
		waits1, wait1 := poolSnapshot()
		// Pool-wide, so concurrent requests share these numbers.
		fields["pool_waits"] = waits1 - waits0
		fields["pool_wait_ms"] = (wait1 - wait0).Milliseconds()
	}
}
