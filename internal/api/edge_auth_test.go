package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vue-project-backend/internal/config"
	"vue-project-backend/internal/store"
)

type capturedEdgeRequest struct {
	method string
	path   string
	query  string
	header http.Header
	body   []byte
}

// fakeEdge records every request and answers 200 with an empty JSON object.
func fakeEdge(t *testing.T) (host, port string, last func() capturedEdgeRequest) {
	t.Helper()
	var mu sync.Mutex
	var got capturedEdgeRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = capturedEdgeRequest{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Clone(), body}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	host, port, _ = strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	return host, port, func() capturedEdgeRequest {
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}

func resetEdgeAuth(t *testing.T) {
	t.Helper()
	edgeAuthMu.Lock()
	edgeAuthHMACOnly = map[[32]byte]time.Time{}
	edgeAuthForceLegacy = false
	edgeAuthMu.Unlock()
	t.Cleanup(func() {
		edgeAuthMu.Lock()
		edgeAuthHMACOnly = map[[32]byte]time.Time{}
		edgeAuthForceLegacy = false
		edgeAuthMu.Unlock()
	})
}

func assertSigned(t *testing.T, token string, got capturedEdgeRequest) {
	t.Helper()
	signed := got.path
	if got.query != "" {
		signed += "?" + got.query
	}
	if err := verifyEdgeSignature(token, got.method, signed, got.header, got.body, time.Now()); err != nil {
		t.Fatalf("request to %s is not validly signed: %v", got.path, err)
	}
}

func assertNoToken(t *testing.T, token string, got capturedEdgeRequest) {
	t.Helper()
	all := got.query + string(got.body) + got.header.Get("Authorization")
	if strings.Contains(all, token) || strings.Contains(all, "fleet-secret") {
		t.Fatalf("request to %s leaks a token: query=%q body=%s auth=%q", got.path, got.query, got.body, got.header.Get("Authorization"))
	}
	if got.header.Get("Authorization") != "" {
		t.Fatalf("request to %s still sends an Authorization header", got.path)
	}
}

func TestL4ClientLegacyEdgeKeepsTokensAndSigns(t *testing.T) {
	resetEdgeAuth(t)
	host, port, last := fakeEdge(t)
	client := NewAgentClient(config.Config{AgentScheme: "http", AgentPort: port, AgentToken: "fleet-secret", AgentL4Path: "/API/L4/l4_firewall_data"})

	if err := client.AddL4BlacklistIP(context.Background(), host, "edge-tok", "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	got := last()
	assertSigned(t, "edge-tok", got)
	if !strings.Contains(string(got.body), `"token":"edge-tok"`) {
		t.Fatalf("legacy edge must still get the body token, got %s", got.body)
	}
	if got.header.Get("Authorization") != "Bearer fleet-secret" {
		t.Fatalf("legacy edge must still get AGENT_TOKEN, got %q", got.header.Get("Authorization"))
	}
}

func TestL4ClientHMACOnlyEdgeSendsNoToken(t *testing.T) {
	resetEdgeAuth(t)
	host, port, last := fakeEdge(t)
	client := NewAgentClient(config.Config{AgentScheme: "http", AgentPort: port, AgentToken: "fleet-secret", AgentL4Path: "/API/L4/l4_firewall_data"})
	recordEdgeAuthCaps("edge-tok", []string{"hmac-v1"})

	calls := map[string]func() error{
		"push":         func() error { return client.PushL4(context.Background(), host, "edge-tok", store.L4Config{}) },
		"options":      func() error { _, err := client.FetchL4Options(context.Background(), host, "edge-tok"); return err },
		"add white":    func() error { return client.AddL4WhitelistIP(context.Background(), host, "edge-tok", "203.0.113.1") },
		"remove white": func() error { return client.RemoveL4WhitelistIP(context.Background(), host, "edge-tok", "203.0.113.1") },
		"clear white":  func() error { return client.ClearL4Whitelist(context.Background(), host, "edge-tok") },
		"add black":    func() error { return client.AddL4BlacklistIP(context.Background(), host, "edge-tok", "203.0.113.2") },
		"remove black": func() error { return client.RemoveL4BlacklistIP(context.Background(), host, "edge-tok", "203.0.113.2") },
		"clear black":  func() error { return client.ClearL4Blacklist(context.Background(), host, "edge-tok") },
	}
	for name, call := range calls {
		if err := call(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := last()
		assertSigned(t, "edge-tok", got)
		assertNoToken(t, "edge-tok", got)
	}
}

func TestEdgeAuthCapsDowngradeAndKillSwitch(t *testing.T) {
	resetEdgeAuth(t)
	recordEdgeAuthCaps("edge-tok", []string{"hmac-v1"})
	if !edgeUsesHMACOnly("edge-tok") {
		t.Fatal("edge advertising hmac-v1 should be HMAC-only")
	}
	if edgeUsesHMACOnly("other-tok") {
		t.Fatal("other edges must stay legacy")
	}
	configureEdgeAuth(true)
	if edgeUsesHMACOnly("edge-tok") || legacyEdgeToken("edge-tok") != "edge-tok" {
		t.Fatal("EDGE_LEGACY_TOKEN_AUTH must force legacy auth")
	}
	configureEdgeAuth(false)
	recordEdgeAuthCaps("edge-tok", nil)
	if edgeUsesHMACOnly("edge-tok") {
		t.Fatal("edge that stops advertising hmac-v1 must fall back to legacy")
	}
}

func TestL7AttackFetchHMACOnly(t *testing.T) {
	resetEdgeAuth(t)
	host, port, last := fakeEdge(t)
	configureL7Edge(config.Config{AgentScheme: "http", AgentPort: port})
	t.Cleanup(func() { configureL7Edge(config.Config{AgentScheme: "http", AgentPort: "5000"}) })
	server := store.ServerView{IP: host, Token: "edge-tok"}

	_, _ = fetchEdgeL7Attack(context.Background(), server, "req-1")
	got := last()
	assertSigned(t, "edge-tok", got)
	if !strings.Contains(got.query, "token=edge-tok") {
		t.Fatalf("legacy edge must still get ?token=, got %q", got.query)
	}

	recordEdgeAuthCaps("edge-tok", []string{"hmac-v1"})
	_, _ = fetchEdgeL7Attack(context.Background(), server, "req-1")
	got = last()
	assertSigned(t, "edge-tok", got)
	assertNoToken(t, "edge-tok", got)
	if !strings.Contains(got.query, "id=req-1") {
		t.Fatalf("incident id must still be sent, got %q", got.query)
	}
}

func TestEdgeAuthErrorMessages(t *testing.T) {
	if _, ok := edgeAuthErrorMessage(http.StatusForbidden, ""); ok {
		t.Fatal("403 is a layer error, not an auth error")
	}
	msg, ok := edgeAuthErrorMessage(http.StatusUnauthorized, `{"error":"stale_timestamp"}`)
	if !ok || !strings.Contains(msg, "NTP") {
		t.Fatalf("stale timestamp should mention clocks, got %q", msg)
	}
	if got := summarizeEdgeLicenseStatus(http.StatusUnauthorized, `{"error":"bad_signature"}`); !strings.Contains(got, "token") {
		t.Fatalf("401 bad_signature should explain the token mismatch, got %q", got)
	}
}
