package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vue-project-backend/internal/config"
	"vue-project-backend/internal/store"
)

func withRole(r *http.Request, role string) *http.Request {
	return r.WithContext(contextWithAuthPrincipal(r.Context(), AuthPrincipal{UserID: 7, Role: role}))
}

func withViewer(r *http.Request, scope viewerScope) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), viewerScopeContextKey{}, scope))
}

func TestSanitizeLogPathAllowlist(t *testing.T) {
	cases := map[string]string{
		"/usr/local/share/dorian/logs/athens/access/access-2026-01-01T10.ndjson": "/usr/local/share/dorian/logs/athens/access/access-2026-01-01T10.ndjson",
		"/var/log/nginx/access.log":          "/var/log/nginx/access.log",
		"":                                   "",
		"/etc/shadow":                        "",
		"/tmp/on":                            "",
		"/var/log/nginx/../../../etc/shadow": "",
		"/usr/local/share/dorian/logs/./x":   "",
		"/var/log/nginx/":                    "",
		"/var/log/nginx/a;cat /etc/shadow":   "",
		"/usr/local/share/dorian/logs-evil/x.log":     "",
		"/usr/local/share/dorian/logs//athens/x.log":  "",
		"/usr/local/share/dorian/athens/nginx/logs/a": "/usr/local/share/dorian/athens/nginx/logs/a",
	}
	for in, want := range cases {
		if got := sanitizeLogPath(in); got != want {
			t.Errorf("sanitizeLogPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactQueryForLog(t *testing.T) {
	got := redactQueryForLog("lines=200&access_token=abc&token=def&api_key=x&Password=p&client_secret=s&path=/var/log/a&flag")
	want := "lines=200&access_token=REDACTED&token=REDACTED&api_key=REDACTED&Password=REDACTED&client_secret=REDACTED&path=/var/log/a&flag"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got := redactQueryForLog("%zz=1&key=2"); got != "%zz=1&key=REDACTED" {
		t.Fatalf("malformed query: %q", got)
	}
}

func TestValidEdgeHost(t *testing.T) {
	for _, ok := range []string{"10.0.0.1", "2001:db8::1", "edge-1.example.com", "localhost"} {
		if !validEdgeHost(ok) {
			t.Errorf("validEdgeHost(%q) = false", ok)
		}
	}
	for _, bad := range []string{"10.0.0.1:22", "http://x", "a b", "x;rm -rf /", "-edge", "a/b"} {
		if validEdgeHost(bad) {
			t.Errorf("validEdgeHost(%q) = true", bad)
		}
	}
}

func TestServerUpdateAdminField(t *testing.T) {
	before := store.ServerView{IP: "1.2.3.4", License: "unified", LicenseFile: "f", Status: "active", Version: "1.0"}
	if f := serverUpdateAdminField(before, serverUpdatePayload{Name: "new", IP: "1.2.3.4", SSHUser: "root"}); f != "" {
		t.Fatalf("unchanged admin fields flagged: %s", f)
	}
	if f := serverUpdateAdminField(before, serverUpdatePayload{IP: "5.6.7.8"}); f != "ip" {
		t.Fatalf("ip change: %q", f)
	}
	if f := serverUpdateAdminField(before, serverUpdatePayload{LicenseType: "l4"}); f != "licenseType" {
		t.Fatalf("license change: %q", f)
	}
	if f := serverUpdateAdminField(before, serverUpdatePayload{Version: "2.0"}); f != "version" {
		t.Fatalf("version change: %q", f)
	}
}

func TestErrorsAsUnwrapsWrappedErrors(t *testing.T) {
	var l7 *l7StatusError
	if !errorsAsL7(fmt.Errorf("push: %w", &l7StatusError{Status: 409}), &l7) || l7.Status != 409 {
		t.Fatal("errorsAsL7 must see through wrapping")
	}
	var edge *edgeLicenseHTTPError
	if !errorsAsEdgeLicense(fmt.Errorf("install: %w", &edgeLicenseHTTPError{Status: 400}), &edge) || edge.Status != 400 {
		t.Fatal("errorsAsEdgeLicense must see through wrapping")
	}
}

func TestCanTouchServerOrSite(t *testing.T) {
	sites := guardSites{sites: map[int64]store.Site{
		10: {ID: 10, ServerIDs: []int64{900}},
	}}
	ctx := context.Background()
	viewer := newViewerScope([]int64{1}).withOwnedSites([]int64{10})
	cases := []struct {
		server, site int64
		want         bool
	}{
		{1, 0, true},
		{2, 0, false},
		{900, 10, true},
		{2, 10, false}, // site is theirs, but edge 2 does not serve it
		{0, 10, true},
		{0, 0, false},
	}
	for _, tc := range cases {
		got, err := viewer.canTouchServerOrSite(ctx, sites, tc.server, tc.site)
		if err != nil || got != tc.want {
			t.Errorf("server=%d site=%d: got %v (%v), want %v", tc.server, tc.site, got, err, tc.want)
		}
	}
	var admin viewerScope
	if ok, _ := admin.canTouchServerOrSite(ctx, sites, 2, 0); !ok {
		t.Fatal("unrestricted viewer must pass")
	}
}

func TestBlacklistFleetFlushIsAdminOnly(t *testing.T) {
	handler := serverBlacklistHandler(nil, nil, nil, nil)

	rec := httptest.NewRecorder()
	req := withViewer(withRole(httptest.NewRequest(http.MethodDelete, "/servers/blacklist", nil), "User"), newViewerScope([]int64{1}))
	handler(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin fleet flush: got %d, want 403", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = withViewer(withRole(httptest.NewRequest(http.MethodDelete, "/servers/blacklist?serverId=2", nil), "User"), newViewerScope([]int64{1}))
	handler(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("non-admin flush of foreign edge: got %d, want 404", rec.Code)
	}
}

func TestWafRuleWritesAreAdminOnly(t *testing.T) {
	rec := httptest.NewRecorder()
	req := withRole(httptest.NewRequest(http.MethodPost, "/waf-rules", strings.NewReader(`{"name":"x"}`)), "User")
	wafRulesHandler(nil)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /waf-rules as user: got %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = withRole(httptest.NewRequest(http.MethodDelete, "/waf-rules/3", nil), "User")
	wafRuleDetailHandler(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE /waf-rules/3 as user: got %d, want 403", rec.Code)
	}
}

func TestProbeHostVersionsIsAdminOnly(t *testing.T) {
	rec := httptest.NewRecorder()
	body := `{"ip":"1.2.3.4","sshUser":"root","sshPassword":"x"}`
	req := withRole(httptest.NewRequest(http.MethodPost, "/api/v1/servers/probe-host-versions", strings.NewReader(body)), "User")
	probeHostVersionsHandler(config.Config{})(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = withRole(httptest.NewRequest(http.MethodPost, "/api/v1/servers/probe-host-versions", strings.NewReader(`{"ip":"1.2.3.4;id","sshUser":"root"}`)), "Admin")
	probeHostVersionsHandler(config.Config{})(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad ip: got %d, want 400", rec.Code)
	}
}

func TestPublicBodyLimit(t *testing.T) {
	var readErr error
	h := withPublicBodyLimit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
	}))
	big := strings.NewReader(strings.Repeat("a", publicRequestBodyLimit+1))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/report_edge_metrics", big))
	if readErr == nil {
		t.Fatal("oversized public report body must fail")
	}
	big = strings.NewReader(strings.Repeat("a", publicRequestBodyLimit+1))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/sites/1/waf/whitelist", big))
	if readErr != nil {
		t.Fatalf("authenticated paths are not limited here: %v", readErr)
	}
}

func TestSetLicenseServerAuth(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://license/create_server", nil)
	setLicenseServerAuth(req, "")
	if req.Header.Get(licenseServerAPIKeyHeader) != "" {
		t.Fatal("no key configured: header must be absent")
	}
	setLicenseServerAuth(req, " k1 ")
	if got := req.Header.Get("X-Dorian-Api-Key"); got != "k1" {
		t.Fatalf("header = %q", got)
	}
}
