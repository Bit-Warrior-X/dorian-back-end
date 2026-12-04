package api

import (
	"net/http"
	"testing"
)

func TestIsPublicAuthPath(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   bool
	}{
		{http.MethodGet, "/health", true},
		{http.MethodGet, "/api/v1/health", true},
		{http.MethodPost, "/auth/login", true},
		{http.MethodPost, "/api/v1/auth/login", true},
		{http.MethodGet, "/api/v1/auth/oauth/providers", true},
		{http.MethodGet, "/api/v1/auth/oauth/google/start", true},
		{http.MethodGet, "/api/v1/auth/oauth/google/callback", true},
		{http.MethodGet, "/api/v1/auth/oauth/github/start", true},
		{http.MethodGet, "/api/v1/auth/oauth/github/callback", true},
		{http.MethodGet, "/api/v1/auth/oauth/sso/start", true},
		{http.MethodGet, "/api/v1/auth/oauth/sso/callback", true},
		{http.MethodPost, "/report_xdp", true},
		{http.MethodPost, "/api/report_xdp", true},
		{http.MethodPost, "/api/v1/report_xdp", true},
		{http.MethodPost, "/api/report_l7_attack", true},
		{http.MethodPost, "/report_l7_attack", true},
		{http.MethodPost, "/api/report_sharing_event", true},
		{http.MethodPost, "/report_sharing_event", true},
		{http.MethodPost, "/api/v1/report_sharing_event", true},
		{http.MethodPost, "/api/report_mac_scan", true},
		{http.MethodPost, "/report_mac_scan", true},
		{http.MethodPost, "/api/v1/report_mac_scan", true},
		{http.MethodPost, "/api/report_shield_decision", true},
		{http.MethodPost, "/report_shield_decision", true},
		{http.MethodPost, "/api/v1/report_shield_decision", true},
		{http.MethodPost, "/api/report_edge_configure", true},
		{http.MethodPost, "/report_edge_configure", true},
		{http.MethodPost, "/api/report_cache_hit", true},
		{http.MethodPost, "/report_cache_hit", true},
		{http.MethodPost, "/api/report_edge_metrics", true},
		{http.MethodPost, "/report_edge_metrics", true},
		{http.MethodPost, "/api/v1/report_edge_metrics", true},
		{http.MethodGet, "/api/get_blocklist_ips", true},
		{http.MethodPost, "/auth/logout", false},
		{http.MethodGet, "/dashboard/summary", false},
		{http.MethodGet, "/users", false},
		{http.MethodGet, "/api/v1/auth/api-tokens", false},
	}
	for _, tc := range cases {
		got := isPublicAuthPath(tc.method, tc.path)
		if got != tc.want {
			t.Fatalf("%s %s: got %v want %v", tc.method, tc.path, got, tc.want)
		}
	}
}
