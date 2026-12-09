package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vue-project-backend/internal/config"
	"vue-project-backend/internal/store"
)

func TestEdgeSignatureRoundTrip(t *testing.T) {
	body := []byte(`{"server_id":7}`)
	req := httptest.NewRequest(http.MethodPost, "http://10.0.0.1:5000/API/L7/l7_update_site", nil)
	now := time.Unix(1_800_000_000, 0)
	signEdgeRequest(req, "edge-token", body, now)

	if err := verifyEdgeSignature("edge-token", req.Method, req.URL.RequestURI(), req.Header, body, now.Add(time.Minute)); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	cases := map[string]func() error{
		"wrong token": func() error {
			return verifyEdgeSignature("other", req.Method, req.URL.RequestURI(), req.Header, body, now)
		},
		"tampered body": func() error {
			return verifyEdgeSignature("edge-token", req.Method, req.URL.RequestURI(), req.Header, []byte(`{"server_id":8}`), now)
		},
		"different path": func() error {
			return verifyEdgeSignature("edge-token", req.Method, "/API/L7/l7_delete_site", req.Header, body, now)
		},
		"replayed later": func() error {
			return verifyEdgeSignature("edge-token", req.Method, req.URL.RequestURI(), req.Header, body, now.Add(10*time.Minute))
		},
		"missing headers": func() error {
			return verifyEdgeSignature("edge-token", req.Method, req.URL.Path, http.Header{}, body, now)
		},
	}
	for name, check := range cases {
		if check() == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

// Two identical requests in the same second get different signatures, so
// Angelos' replay guard does not refuse the second one; each still verifies
// against path?query as Angelos checks it.
func TestEdgeSignatureNonceMakesIdenticalRequestsDistinct(t *testing.T) {
	body := []byte(`{"server_id":7}`)
	now := time.Unix(1_800_000_000, 0)
	a := httptest.NewRequest(http.MethodPost, "http://10.0.0.1:5000/API/L7/l7_update_site", nil)
	b := httptest.NewRequest(http.MethodPost, "http://10.0.0.1:5000/API/L7/l7_update_site", nil)
	signEdgeRequest(a, "edge-token", body, now)
	signEdgeRequest(b, "edge-token", body, now)
	if a.Header.Get(edgeSignatureHeader) == b.Header.Get(edgeSignatureHeader) {
		t.Fatal("identical requests in one second share a signature")
	}
	if a.URL.Query().Get(edgeSignatureNonceParam) == "" {
		t.Fatal("no nonce in the query")
	}
	for _, r := range []*http.Request{a, b} {
		if err := verifyEdgeSignature("edge-token", r.Method, r.URL.Path+"?"+r.URL.RawQuery, r.Header, body, now); err != nil {
			t.Fatalf("signature with nonce rejected: %v", err)
		}
		if verifyEdgeSignature("edge-token", r.Method, r.URL.Path, r.Header, body, now) == nil {
			t.Fatal("signature must cover the nonce")
		}
	}
	// Existing query parameters are kept and signed.
	c := httptest.NewRequest(http.MethodGet, "http://10.0.0.1:5000/API/attacks?since=5&limit=10", nil)
	signEdgeRequest(c, "edge-token", nil, now)
	if c.URL.Query().Get("since") != "5" || c.URL.Query().Get("limit") != "10" {
		t.Fatalf("query lost: %s", c.URL.RawQuery)
	}
	if err := verifyEdgeSignature("edge-token", c.Method, c.URL.RequestURI(), c.Header, nil, now); err != nil {
		t.Fatalf("signed GET rejected: %v", err)
	}
}

func TestNewL7EdgeRequestSignsAndHonoursAgentConfig(t *testing.T) {
	var got *http.Request
	var gotBody []byte
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer edge.Close()

	host, port, _ := strings.Cut(strings.TrimPrefix(edge.URL, "http://"), ":")
	configureL7Edge(config.Config{AgentScheme: "http", AgentPort: port})
	t.Cleanup(func() { configureL7Edge(config.Config{AgentScheme: "http", AgentPort: "5000"}) })

	body := []byte(`{"site_id":1}`)
	req, err := newL7EdgeRequest(context.Background(), store.ServerView{IP: host, Token: "tok-1"}, "/API/L7/l7_update_site", body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := l7EdgeClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got == nil || got.URL.Path != "/API/L7/l7_update_site" {
		t.Fatalf("edge did not receive the request: %+v", got)
	}
	if strings.Contains(got.Header.Get(edgeSignatureHeader)+got.Header.Get("Authorization"), "tok-1") {
		t.Fatal("edge token must not be sent in clear")
	}
	if err := verifyEdgeSignature("tok-1", got.Method, got.URL.RequestURI(), got.Header, gotBody, time.Now()); err != nil {
		t.Fatalf("edge-side verification failed: %v", err)
	}
}
