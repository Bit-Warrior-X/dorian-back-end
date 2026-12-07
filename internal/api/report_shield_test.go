package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vue-project-backend/internal/config"
	"vue-project-backend/internal/store"
)

type stubServersByToken struct {
	store.ServerStore
	byToken map[string]store.Server
}

func (s stubServersByToken) GetByToken(_ context.Context, token string) (store.Server, error) {
	if server, ok := s.byToken[token]; ok {
		return server, nil
	}
	return store.Server{}, context.Canceled
}

type stubShieldSharing struct {
	store.ShieldSharingStore
	events   []store.ShieldSharingEvent
	macs     []store.ShieldMacScanEvent
	closed   []store.ShieldClosedUser
	nextID   int64
}

func (s *stubShieldSharing) CreateEvent(_ context.Context, serverID int64, input store.ShieldSharingEventInput) (store.ShieldSharingEvent, error) {
	s.nextID++
	ev := store.ShieldSharingEvent{
		ID:            s.nextID,
		SiteID:        input.SiteID,
		ServerID:      serverID,
		Username:      input.Username,
		Kind:          input.Kind,
		IPCount:       input.IPCount,
		ProviderCount: input.ProviderCount,
		IPs:           input.IPs,
		Providers:     input.Providers,
		Detail:        input.Detail,
		CreatedAt:     time.Now().UTC(),
	}
	s.events = append(s.events, ev)
	return ev, nil
}

func (s *stubShieldSharing) CreateMacScan(_ context.Context, serverID int64, input store.ShieldMacScanInput) (store.ShieldMacScanEvent, error) {
	s.nextID++
	ev := store.ShieldMacScanEvent{
		ID:        s.nextID,
		SiteID:    input.SiteID,
		ServerID:  serverID,
		IP:        input.IP,
		MACCount:  input.MACCount,
		Detail:    input.Detail,
		CreatedAt: time.Now().UTC(),
	}
	s.macs = append(s.macs, ev)
	return ev, nil
}

func (s *stubShieldSharing) ListClosed(_ context.Context, siteID int64) ([]store.ShieldClosedUser, error) {
	out := make([]store.ShieldClosedUser, 0)
	for _, c := range s.closed {
		if c.SiteID == siteID {
			out = append(out, c)
		}
	}
	return out, nil
}

type stubShieldDecisions struct {
	store.ShieldDecisionStore
	rows   []store.ShieldDecision
	nextID int64
}

func (s *stubShieldDecisions) Create(_ context.Context, serverID int64, input store.ShieldDecisionInput) (store.ShieldDecision, error) {
	s.nextID++
	row := store.ShieldDecision{
		ID:        s.nextID,
		SiteID:    input.SiteID,
		ServerID:  serverID,
		IP:        input.IP,
		Username:  input.Username,
		Decision:  input.Decision,
		DryRun:    input.DryRun,
		Path:      input.Path,
		Detail:    input.Detail,
		CreatedAt: time.Now().UTC(),
	}
	s.rows = append(s.rows, row)
	return row, nil
}

func TestWithAuthAllowsShieldEdgeIngest(t *testing.T) {
	cfg := config.Config{JWTSecret: "test-jwt-secret-for-shield"}
	reached := false
	handler := withAuth(cfg, nil, nil, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusNoContent)
	}))

	paths := []string{
		"/api/report_shield_decision",
		"/api/report_sharing_event",
		"/api/report_mac_scan",
		"/report_shield_decision",
		"/api/v1/report_mac_scan",
	}
	for _, path := range paths {
		reached = false
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer edge-agent-token-not-a-jwt")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s: status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if !reached {
			t.Fatalf("%s: handler not reached (still blocked by withAuth)", path)
		}
		if strings.Contains(rec.Body.String(), "Invalid or expired session token") {
			t.Fatalf("%s: session auth still applied", path)
		}
	}
}

func TestWithAuthStillRejectsEdgeBearerOnProtectedPath(t *testing.T) {
	cfg := config.Config{JWTSecret: "test-jwt-secret-for-shield"}
	handler := withAuth(cfg, nil, nil, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/sites/1/shield/overview", nil)
	req.Header.Set("Authorization", "Bearer edge-agent-token-not-a-jwt")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Invalid or expired session token") {
		t.Fatalf("expected session error, got %s", rec.Body.String())
	}
}

func TestReportShieldDecisionAcceptsBearerAndDryRun(t *testing.T) {
	servers := stubServersByToken{byToken: map[string]store.Server{
		"edge-tok": {ID: 42, Name: "edge-a"},
	}}
	decisions := &stubShieldDecisions{}
	handler := reportShieldDecisionHandler(servers, decisions, nil)

	body := `{"site_id":9,"ip":"203.0.113.8","username":"u1","decision":"filter","dry_run":true,"path":"/player_api.php","detail":"ua match"}`
	req := httptest.NewRequest(http.MethodPost, "/api/report_shield_decision", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer edge-tok")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(decisions.rows) != 1 {
		t.Fatalf("rows=%d", len(decisions.rows))
	}
	row := decisions.rows[0]
	if row.ServerID != 42 || row.SiteID != 9 || !row.DryRun || row.Decision != "filter" {
		t.Fatalf("row=%+v", row)
	}
}

func TestReportSharingEventFlatFields(t *testing.T) {
	servers := stubServersByToken{byToken: map[string]store.Server{
		"edge-tok": {ID: 7},
	}}
	sharing := &stubShieldSharing{}
	handler := reportSharingEventHandler(servers, sharing)

	body := `{"token":"edge-tok","site_id":3,"username":"alice","kind":"close","ip_count":4,"provider_count":2,"ips":["1.1.1.1"],"providers":["AS1"],"detail":"threshold"}`
	req := httptest.NewRequest(http.MethodPost, "/api/report_sharing_event", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(sharing.events) != 1 || sharing.events[0].Kind != "close" || sharing.events[0].ServerID != 7 {
		t.Fatalf("events=%+v", sharing.events)
	}
}

func TestReportMacScanAcceptsBearer(t *testing.T) {
	servers := stubServersByToken{byToken: map[string]store.Server{
		"edge-tok": {ID: 11},
	}}
	sharing := &stubShieldSharing{}
	handler := reportMacScanHandler(servers, sharing)

	body := `{"site_id":5,"ip":"198.51.100.2","mac_count":40,"detail":"portal flood"}`
	req := httptest.NewRequest(http.MethodPost, "/api/report_mac_scan", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer edge-tok")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(sharing.macs) != 1 || sharing.macs[0].MACCount != 40 || sharing.macs[0].ServerID != 11 {
		t.Fatalf("macs=%+v", sharing.macs)
	}
}

func TestReportShieldDecisionMissingTokenForbidden(t *testing.T) {
	handler := reportShieldDecisionHandler(stubServersByToken{byToken: map[string]store.Server{}}, &stubShieldDecisions{}, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/report_shield_decision", strings.NewReader(`{"site_id":1,"decision":"ban"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestShieldFeedsDecodeFromEdgeConfigure(t *testing.T) {
	raw := `{
		"token":"t","command":"report_edge_configure",
		"shield_feeds":{
			"ok":true,
			"total_cidrs":"12345",
			"updated_at":"2026-11-26T08:00:00Z",
			"feeds":{"spamhaus_drop":8000,"firehol_level1":4345}
		}
	}`
	var payload edgeConfigureReportPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ShieldFeeds == nil || !payload.ShieldFeeds.OK {
		t.Fatalf("feeds=%+v", payload.ShieldFeeds)
	}
	if payload.ShieldFeeds.TotalCIDRs.Int64() != 12345 {
		t.Fatalf("total=%d", payload.ShieldFeeds.TotalCIDRs.Int64())
	}
	if payload.ShieldFeeds.Feeds["spamhaus_drop"].Int64() != 8000 {
		t.Fatalf("feeds=%+v", payload.ShieldFeeds.Feeds)
	}
}

func TestShieldFeedsDecodeEmptyReport(t *testing.T) {
	raw := `{"token":"t","command":"report_edge_configure","shield_feeds":{"ok":false,"total_cidrs":0,"feeds":{}}}`
	var payload edgeConfigureReportPayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ShieldFeeds == nil || payload.ShieldFeeds.OK {
		t.Fatalf("expected empty ok=false, got %+v", payload.ShieldFeeds)
	}
}

func TestBadIPChipStates(t *testing.T) {
	pending := badIPChip(nil)
	if pending.State != "pending" {
		t.Fatalf("empty: %+v", pending)
	}

	now := time.Now().UTC()
	ok := badIPChip([]store.ShieldFeedStatus{{
		ServerID: 1, OK: true, TotalCIDRs: 1000, UpdatedAt: &now,
		Feeds: map[string]int{"spamhaus_drop": 1000},
	}})
	if ok.State != "ok" || !strings.Contains(ok.Detail, "1000 CIDRs") {
		t.Fatalf("ok chip: %+v", ok)
	}

	warn := badIPChip([]store.ShieldFeedStatus{{
		ServerID: 1, OK: false, TotalCIDRs: 0,
	}})
	if warn.State != "warn" {
		t.Fatalf("warn chip: %+v", warn)
	}
}

type stubShieldSettings struct {
	store.ShieldSettingsStore
	settings store.ShieldSettings
}

func (s stubShieldSettings) Get(_ context.Context, _ int64) (store.ShieldSettings, error) {
	return s.settings, nil
}

type stubShieldFilters struct {
	store.ShieldRequestFilterStore
	filters []store.ShieldRequestFilter
}

func (s stubShieldFilters) ListBySite(_ context.Context, _ int64) ([]store.ShieldRequestFilter, error) {
	return s.filters, nil
}

type stubShieldUserBlocks struct {
	store.ShieldUserBlockStore
	blocks []store.ShieldUserBlock
}

func (s stubShieldUserBlocks) ListBySite(_ context.Context, _ int64) ([]store.ShieldUserBlock, error) {
	return s.blocks, nil
}

func TestBuildL7ShieldPayloadOmitsOpenClosedUsers(t *testing.T) {
	opensAt := time.Now().Add(2 * time.Hour).UTC()
	sharing := &stubShieldSharing{closed: []store.ShieldClosedUser{
		{ID: 1, SiteID: 9, Username: "closed-user", Status: store.ShieldClosedStatusClosed, CloseCount: 1, OpensAt: &opensAt},
		{ID: 2, SiteID: 9, Username: "perm-user", Status: store.ShieldClosedStatusPermanent, CloseCount: 3},
		{ID: 3, SiteID: 9, Username: "reopened-user", Status: store.ShieldClosedStatusOpen, CloseCount: 1, ReopenCount: 1},
	}}
	deps := siteL7Stores{
		shieldSettings: stubShieldSettings{settings: store.DefaultShieldSettings()},
		shieldFilters:  stubShieldFilters{filters: []store.ShieldRequestFilter{{ID: 1, Name: "bots", DryRun: true}}},
		shieldUserBlocks: stubShieldUserBlocks{blocks: []store.ShieldUserBlock{
			{ID: 10, Username: "manual-ban", Permanent: true, Reason: "abuse"},
		}},
		shieldSharing: sharing,
	}

	payload, err := buildL7ShieldPayload(context.Background(), store.Site{ID: 9, Domain: "tv.example.com"}, deps)
	if err != nil {
		t.Fatal(err)
	}
	if payload.SiteID != 9 || payload.Domain != "tv.example.com" {
		t.Fatalf("site=%+v", payload)
	}
	if len(payload.Filters) != 1 || !payload.Filters[0].DryRun {
		t.Fatalf("filters=%+v", payload.Filters)
	}
	if len(payload.UserBlocks) != 1 || payload.UserBlocks[0].Username != "manual-ban" {
		t.Fatalf("blocks=%+v", payload.UserBlocks)
	}
	if len(payload.ClosedUsers) != 2 {
		t.Fatalf("closed_users should omit open; got %+v", payload.ClosedUsers)
	}
	names := map[string]string{}
	for _, c := range payload.ClosedUsers {
		names[c.Username] = c.Status
	}
	if names["closed-user"] != store.ShieldClosedStatusClosed || names["perm-user"] != store.ShieldClosedStatusPermanent {
		t.Fatalf("names=%v", names)
	}
	if _, ok := names["reopened-user"]; ok {
		t.Fatal("reopened user must be omitted so edge clears Redis gate")
	}
}
