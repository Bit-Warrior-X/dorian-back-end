package api

import (
	"context"
	"strings"
	"testing"

	"vue-project-backend/internal/store"
)

type layerServers struct {
	store.ServerStore
	views map[int64]store.ServerView
}

func (s layerServers) GetView(_ context.Context, id int64) (store.ServerView, error) {
	if v, ok := s.views[id]; ok {
		return v, nil
	}
	return store.ServerView{}, store.ErrNotFound
}

// withPanelOrders swaps the package-level order store for one test.
func withPanelOrders(t *testing.T, orders store.OrderStore) {
	t.Helper()
	prev := panelOrderStore
	panelOrderStore = orders
	t.Cleanup(func() { panelOrderStore = prev })
}

func TestEdgeServesL7(t *testing.T) {
	withPanelOrders(t, newTestGuard().orders)
	ctx := context.Background()
	cases := []struct {
		name   string
		server store.ServerView
		want   bool
	}{
		{"L4 license row", store.ServerView{ID: 1}, false},
		{"L7 license row", store.ServerView{ID: 2}, true},
		{"license row wins over deployed type", store.ServerView{ID: 2, License: "L4"}, true},
		{"no row, deployed L4", store.ServerView{ID: 42, License: "L4"}, false},
		{"no row, deployed Unified", store.ServerView{ID: 42, License: "Unified"}, true},
		{"no row, deployed Trial", store.ServerView{ID: 42, License: "Trial"}, true},
		{"no row, nothing deployed", store.ServerView{ID: 42}, true},
		{"lookup error falls back to deployed type", store.ServerView{ID: 666, License: "L4"}, false},
	}
	for _, tc := range cases {
		if got := edgeServesL7(ctx, tc.server); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCallL7UpdateSiteRefusesL4OnlyEdge(t *testing.T) {
	withPanelOrders(t, newTestGuard().orders)
	servers := layerServers{views: map[int64]store.ServerView{
		1:  {ID: 1, Name: "l4-edge", IP: "192.0.2.1"},
		42: {ID: 42, Name: "admin-l4-edge", IP: "192.0.2.42", License: "L4"},
	}}
	sites := guardSites{sites: map[int64]store.Site{
		20: {ID: 20, Domain: "shop.example.com", ServerIDs: []int64{1, 42}},
	}}
	report, err := callL7UpdateSite(context.Background(), servers, sites, 20, siteL7Stores{})
	if err != nil {
		t.Fatalf("callL7UpdateSite: %v", err)
	}
	if len(report.Succeeded) != 0 || len(report.Failed) != 2 {
		t.Fatalf("want both edges failed, got %+v", report)
	}
	for _, f := range report.Failed {
		if !strings.Contains(f.Error, "no L7 license") {
			t.Errorf("edge %d: unexpected error %q", f.ServerID, f.Error)
		}
	}
}

func TestTemporaryBlacklistSyncSkipsL4OnlyEdge(t *testing.T) {
	withPanelOrders(t, newTestGuard().orders)
	servers := layerServers{views: map[int64]store.ServerView{1: {ID: 1, Name: "l4-edge", IP: "192.0.2.1"}}}
	// A nil blacklist store would panic if the sync went past the layer check.
	if err := callL7UpdateTemporaryBlacklist(context.Background(), servers, 1, nil); err != nil {
		t.Fatalf("want no-op on an L4-only edge, got %v", err)
	}
}
