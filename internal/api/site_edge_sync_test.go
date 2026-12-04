package api

import (
	"context"
	"reflect"
	"sort"
	"testing"

	"vue-project-backend/internal/store"
)

type syncSites struct {
	store.SiteStore
	assigned []int64
}

func (s *syncSites) UpdateSiteServers(_ context.Context, _ int64, ids []int64) error {
	s.assigned = append([]int64(nil), ids...)
	return nil
}

func (s *syncSites) Get(_ context.Context, id int64) (store.Site, error) {
	return store.Site{ID: id, ServerIDs: s.assigned}, nil
}

type syncPorts struct {
	store.SiteListeningPortStore
	cleared []int64
}

func (p *syncPorts) DeleteForServers(_ context.Context, _ int64, ids []int64) error {
	p.cleared = append([]int64(nil), ids...)
	return nil
}

func sortedIDs(ids []int64) []int64 {
	out := append([]int64(nil), ids...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func TestApplySiteEdgeSyncRetainsExistingEdges(t *testing.T) {
	report := edgeSyncReport{
		Succeeded: []edgeSyncServerInfo{{ServerID: 1}},
		Failed:    []edgeSyncServerInfo{{ServerID: 2}, {ServerID: 3}},
	}

	cases := []struct {
		name        string
		retain      []int64
		wantAssign  []int64
		wantCleared []int64
	}{
		{"new site drops failed edges", nil, []int64{1}, []int64{2, 3}},
		{"existing edge kept, new edge dropped", []int64{1, 2}, []int64{1, 2}, []int64{3}},
		{"background sync keeps all", []int64{1, 2, 3}, []int64{1, 2, 3}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sites := &syncSites{}
			ports := &syncPorts{}
			site, err := applySiteEdgeSync(context.Background(), sites, ports, 7, report, tc.retain)
			if err != nil {
				t.Fatal(err)
			}
			if got := sortedIDs(site.ServerIDs); !reflect.DeepEqual(got, tc.wantAssign) {
				t.Fatalf("assigned = %v, want %v", got, tc.wantAssign)
			}
			if got := sortedIDs(ports.cleared); len(got) != len(tc.wantCleared) || (len(got) > 0 && !reflect.DeepEqual(got, tc.wantCleared)) {
				t.Fatalf("cleared ports for %v, want %v", got, tc.wantCleared)
			}
		})
	}
}
