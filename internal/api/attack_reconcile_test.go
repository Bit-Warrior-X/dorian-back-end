package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"vue-project-backend/internal/store"
)

func TestSecurityEventIDMatchesEdgeFormat(t *testing.T) {
	at := time.Unix(1796040125, 0)
	cases := []struct {
		report store.SecurityEventReport
		want   string
	}{
		{store.SecurityEventReport{Command: "report_attack", Data: "attack_start", ReqID: "1883284568014849"}, "1883284568014849:report_attack:attack_start"},
		{store.SecurityEventReport{Command: "report_protection", Data: "EVENT_TCP_RST_ATTACK_PROTECION_MODE_START", ReqID: "1883284568014849"}, "1883284568014849:report_protection:EVENT_TCP_RST_ATTACK_PROTECION_MODE_START"},
		{store.SecurityEventReport{Command: "report_block_ip", SourceIP: "1.2.3.4", ReqID: "1883284568014849"}, "1883284568014849:report_block_ip:1.2.3.4:1796040125"},
		{store.SecurityEventReport{Command: "report_license", Data: "valid"}, "-:report_license:valid:1796040125"},
	}
	for _, tc := range cases {
		if got := store.SecurityEventID(tc.report, at); got != tc.want {
			t.Fatalf("SecurityEventID(%+v) = %q, want %q", tc.report, got, tc.want)
		}
	}
}

func TestFetchEdgeAttackListSignsAndPages(t *testing.T) {
	const token = "edge-token"
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if err := verifyEdgeSignature(token, r.Method, r.URL.RequestURI(), r.Header, nil, time.Now()); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		items := []map[string]any{}
		for i := int64(0); i < 700; i++ {
			started := 1796040000 + i
			if started < since || len(items) >= limit {
				continue
			}
			items = append(items, map[string]any{"req_id": strconv.FormatInt(started, 10), "layer": "L4", "status": "ended", "started_at": started, "ended_at": started + 5})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	}))
	defer srv.Close()

	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	l7EdgeMu.Lock()
	prevPort := l7EdgePort
	l7EdgePort = port
	l7EdgeMu.Unlock()
	defer func() {
		l7EdgeMu.Lock()
		l7EdgePort = prevPort
		l7EdgeMu.Unlock()
	}()

	items, err := fetchEdgeAttackList(context.Background(), store.ServerView{IP: host, Token: token}, time.Unix(1796040000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 700 || calls != 2 {
		t.Fatalf("got %d items in %d calls, want 700 in 2", len(items), calls)
	}
	if items[699].EndedAt == nil || *items[699].EndedAt != 1796040704 {
		t.Fatalf("last item = %+v", items[699])
	}
}

func TestFetchEdgeAttackListUnsupported(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	l7EdgeMu.Lock()
	prevPort := l7EdgePort
	l7EdgePort = port
	l7EdgeMu.Unlock()
	defer func() {
		l7EdgeMu.Lock()
		l7EdgePort = prevPort
		l7EdgeMu.Unlock()
	}()
	if _, err := fetchEdgeAttackList(context.Background(), store.ServerView{IP: host, Token: "x"}, time.Now()); err != errEdgeAttackListUnsupported {
		t.Fatalf("err = %v, want errEdgeAttackListUnsupported", err)
	}
}
