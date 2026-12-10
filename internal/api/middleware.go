package api

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vue-project-backend/internal/applog"
	"vue-project-backend/internal/config"
)

type corsConfig struct {
	allowAll bool
	allowed  map[string]struct{}
}

func withCORS(cfg config.Config, next http.Handler) http.Handler {
	cors := corsConfig{
		allowAll: cfg.AllowAllCORS,
		allowed:  map[string]struct{}{},
	}

	if !cors.allowAll {
		for _, origin := range cfg.AllowedOrigins {
			cors.allowed[origin] = struct{}{}
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		allowed := origin != "" && cors.isAllowed(origin)
		if allowed {
			if cors.allowAll {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
			}
			requestedHeaders := r.Header.Get("Access-Control-Request-Headers")
			if requestedHeaders != "" {
				w.Header().Set("Access-Control-Allow-Headers", requestedHeaders)
				w.Header().Add("Vary", "Access-Control-Request-Headers")
			} else {
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Actor-Id, X-Actor-Name, X-Actor-Email, X-Actor-Role")
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		}

		if r.Method == http.MethodOptions {
			if !allowed {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (c corsConfig) isAllowed(origin string) bool {
	if c.allowAll {
		return true
	}
	if origin == "" {
		return false
	}
	_, ok := c.allowed[origin]
	return ok
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	// ctx is the request's context, so writeErrorResponse can tell a failure
	// caused by the client leaving (a page change cancels its queries) from a
	// real one.
	ctx context.Context
}

// clientGone reports whether w belongs to a request whose client has already
// disconnected (its context is cancelled). Errors written then are not
// failures of the panel: the browser left, and the query was cancelled.
func clientGone(w http.ResponseWriter) bool {
	// Inner middleware (audit) wraps the recorder again: unwrap down to it.
	for i := 0; i < 8 && w != nil; i++ {
		if rec, ok := w.(*statusRecorder); ok {
			return rec.ctx != nil && rec.ctx.Err() != nil
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
	return false
}

// Unwrap returns the wrapped writer (http.ResponseController convention).
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

// Hijack forwards to the underlying ResponseWriter so WebSocket upgrades work
// through the logging wrapper (gorilla/websocket requires http.Hijacker).
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := s.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("responseWriter does not support hijacking")
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func withRequestLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if reqID == "" {
			reqID = strings.TrimSpace(r.Header.Get("X-Request-ID"))
		}
		if reqID == "" {
			reqID = fmt.Sprintf("%d-%d", start.UnixNano(), time.Now().UnixNano()%1_000_000)
		}
		w.Header().Set("X-Request-Id", reqID)

		r, timing := withRequestTiming(r)
		waits0, wait0 := poolSnapshot()
		rec := &statusRecorder{ResponseWriter: w, status: 0, ctx: r.Context()}
		next.ServeHTTP(rec, r)
		end := time.Now()
		duration := end.Sub(start)
		path := r.URL.Path
		if strings.TrimSpace(path) == "" {
			path = "/"
		}
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		level := "info"
		gone := r.Context().Err() != nil
		if status >= 500 && !gone {
			level = "error"
		} else if status >= 400 && !gone {
			level = "warn"
		}
		fields := map[string]any{
			"req_id":      reqID,
			"method":      r.Method,
			"path":        path,
			"status":      status,
			"duration_ms": duration.Milliseconds(),
		}
		if gone {
			fields["client_gone"] = true
		}
		if remote := strings.TrimSpace(r.RemoteAddr); remote != "" {
			fields["remote"] = remote
		}
		if q := r.URL.RawQuery; q != "" {
			fields["query"] = oneLineLogPreview(redactQueryForLog(q), 200)
		}
		addSlowRequestBreakdown(fields, start, end, timing, waits0, wait0)
		applog.Event(level, "api", "http_request", fields)
	})
}

// sensitiveQueryKeys are query parameters whose values never reach the logs.
var sensitiveQueryKeys = map[string]bool{
	"token": true, "access_token": true, "refresh_token": true, "id_token": true,
	"api_key": true, "apikey": true, "key": true, "secret": true, "client_secret": true,
	"password": true, "pass": true, "passwd": true, "code": true, "signature": true, "sig": true,
}

func isSensitiveQueryKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	if sensitiveQueryKeys[key] {
		return true
	}
	for _, part := range []string{"token", "secret", "password", "passwd", "api_key", "apikey"} {
		if strings.Contains(key, part) {
			return true
		}
	}
	return false
}

// redactQueryForLog replaces the values of credential-like query parameters
// (e.g. ?access_token= on the access-log WebSocket) with REDACTED. It keeps the
// original order and does not fail on malformed queries.
func redactQueryForLog(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		name, _, hasValue := strings.Cut(part, "=")
		if !hasValue {
			continue
		}
		key, err := url.QueryUnescape(name)
		if err != nil {
			key = name
		}
		if isSensitiveQueryKey(key) {
			parts[i] = name + "=REDACTED"
		}
	}
	return strings.Join(parts, "&")
}

// publicRequestBodyLimit caps bodies on unauthenticated endpoints (edge reports,
// get_*_ips, login). Edge reports are small JSON documents; report_xdp already
// reads at most 1 MiB.
const publicRequestBodyLimit = 8 << 20

// withPublicBodyLimit bounds request bodies on the public (no-auth) paths so an
// anonymous caller cannot stream an unbounded body into a JSON decoder.
func withPublicBodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && isPublicAuthPath(r.Method, r.URL.Path) {
			r.Body = http.MaxBytesReader(w, r.Body, publicRequestBodyLimit)
		}
		next.ServeHTTP(w, r)
	})
}
