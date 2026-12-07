package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"vue-project-backend/internal/store"
)

// syncLog records which per-layer replacements the report handler ran.
type syncLog map[string]bool

type reportServers struct{ store.ServerStore }

func (reportServers) GetByToken(context.Context, string) (store.Server, error) {
	return store.Server{ID: 7, Name: "edge-7"}, nil
}

type reportL4 struct{ store.L4Store }

func (reportL4) GetByServerID(context.Context, int64) (store.L4Config, error) {
	return store.L4Config{}, store.ErrNotFound
}

type reportWhitelist struct {
	store.L4WhitelistStore
	log syncLog
}

func (f reportWhitelist) ReplaceByServer(context.Context, int64, []store.L4WhitelistInput) error {
	f.log["l4 whitelist"] = true
	return nil
}

type reportPorts struct {
	store.ListeningPortStore
	log syncLog
}

func (f reportPorts) ReplaceByServer(context.Context, int64, []store.ListeningPortInput) ([]store.ListeningPort, error) {
	f.log["l7 listening ports"] = true
	return nil, nil
}

type reportBlacklist struct {
	store.BlacklistStore
	log syncLog
}

func (f reportBlacklist) ReplaceL4Temporary(context.Context, int64, []store.TemporaryBlacklistPayload) error {
	f.log["l4 live blocks"] = true
	return nil
}

func (f reportBlacklist) ReplaceForServer(context.Context, int64, []store.TemporaryBlacklistPayload) error {
	f.log["l7 temporary blocks"] = true
	return nil
}

func runEdgeReport(t *testing.T, body string) []string {
	t.Helper()
	log := syncLog{}
	handler := reportEdgeConfigureHandler(reportServers{}, reportL4{}, reportWhitelist{log: log}, nil,
		reportPorts{log: log}, reportBlacklist{log: log}, nil, nil, nil, nil, nil, nil, nil)
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodPost, "/report_edge_configure", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	out := make([]string, 0, len(log))
	for k := range log {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestEdgeReportSyncsOnlyReportedLayers(t *testing.T) {
	cases := []struct {
		name, body string
		want       string
	}{
		{"both layers", `{"token":"t","l4":{"whitelist":[]},"l7":{"edge":{}}}`,
			"l4 live blocks,l4 whitelist,l7 listening ports,l7 temporary blocks"},
		// An L4-only edge leaves l7 out: its listening ports and L7 blocks stay.
		{"L4 only", `{"token":"t","l4":{"whitelist":[]}}`, "l4 live blocks,l4 whitelist"},
		// An L7-only edge leaves l4 out: its L4 lists stay.
		{"L7 only", `{"token":"t","l7":{"edge":{}}}`, "l7 listening ports,l7 temporary blocks"},
		// What current Angelos sends on an L7-only edge: no l4 section, but
		// empty top-level lists. The L4 lists must stay untouched.
		{"L7 only, current Angelos", `{"token":"t","whitelist":[],"blocklist":[],"l7":{"edge":{}}}`,
			"l7 listening ports,l7 temporary blocks"},
		// A pre-section report (neither l4 nor l7) uses the top-level lists.
		{"legacy report without sections", `{"token":"t","whitelist":[],"blocklist":[]}`,
			"l4 live blocks,l4 whitelist"},
	}
	for _, tc := range cases {
		if got := strings.Join(runEdgeReport(t, tc.body), ","); got != tc.want {
			t.Errorf("%s: synced %q, want %q", tc.name, got, tc.want)
		}
	}
}
