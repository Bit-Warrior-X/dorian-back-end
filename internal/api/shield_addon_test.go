package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"vue-project-backend/internal/store"
)

// addonShieldStore keeps one site's Shield settings in memory.
type addonShieldStore struct {
	store.ShieldSettingsStore
	settings store.ShieldSettings
}

func (s *addonShieldStore) Get(context.Context, int64) (store.ShieldSettings, error) {
	return s.settings, nil
}

func (s *addonShieldStore) Upsert(_ context.Context, _ int64, in store.ShieldSettings) (store.ShieldSettings, error) {
	s.settings = store.NormalizeShieldSettings(in)
	return s.settings, nil
}

type addonFilterStore struct{ store.ShieldRequestFilterStore }

func (addonFilterStore) ListBySite(context.Context, int64) ([]store.ShieldRequestFilter, error) {
	return nil, nil
}

// One site with no edges, so a push has nowhere to go.
type addonSiteStore struct{ store.SiteStore }

func (addonSiteStore) Get(_ context.Context, id int64) (store.Site, error) {
	return store.Site{ID: id, Domain: "shop.example"}, nil
}

// The Xtream API limit belongs to the Shield add-on: the simulator applies it
// only when the add-on is on and only to Xtream API paths, as Athens does.
func TestSimulatedAPILimitNeedsAddon(t *testing.T) {
	limited := func(enabled bool, path string) bool {
		settings := store.DefaultShieldSettings()
		settings.Enabled = enabled
		deps := protectionCheckDeps{shield: &addonShieldStore{settings: settings}, filters: addonFilterStore{}}
		in := protectionCheckInput{Path: path, IP: "198.51.100.7", RequestCount: 600, WindowSeconds: 60}
		notes := []string{}
		res := evaluateShieldProtection(context.Background(), deps, 1, in, protectionLayerResult{}, &notes)
		for _, m := range res.Matches {
			if m.Group == "api_limit" {
				return true
			}
		}
		return false
	}
	if limited(false, "/player_api.php") {
		t.Fatal("API limit applied with the add-on off")
	}
	if limited(true, "/index.html") {
		t.Fatal("API limit applied to a non-Xtream path")
	}
	if !limited(true, "/player_api.php") {
		t.Fatal("API limit not applied to an Xtream API path with the add-on on")
	}
}

// A customer save keeps the plan; only an admin changes it.
func TestShieldPlanAdminOnly(t *testing.T) {
	put := func(role string, shield *addonShieldStore, body store.ShieldSettings) int {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPut, "/sites/9/shield", bytes.NewReader(raw))
		r = r.WithContext(contextWithAuthPrincipal(r.Context(), AuthPrincipal{Role: role}))
		w := httptest.NewRecorder()
		if !tryHandleSiteShield(w, r, addonSiteStore{}, nil, shield, nil, nil, addonFilterStore{}, nil, nil, nil, nil, nil) {
			t.Fatal("request not handled")
		}
		return w.Code
	}
	limited := store.DefaultShieldSettings()
	limited.Tier = store.ShieldTierLimited

	shield := &addonShieldStore{settings: limited}
	want := limited
	want.Tier = store.ShieldTierFull
	want.Enabled = true
	if code := put("User", shield, want); code != http.StatusOK {
		t.Fatalf("customer save: %d", code)
	}
	if shield.settings.Tier != store.ShieldTierLimited {
		t.Fatalf("customer raised the plan to %q", shield.settings.Tier)
	}
	if !shield.settings.Enabled {
		t.Fatal("customer save lost the other fields")
	}

	if code := put("Admin", shield, want); code != http.StatusOK {
		t.Fatalf("admin save: %d", code)
	}
	if shield.settings.Tier != store.ShieldTierFull {
		t.Fatalf("admin could not change the plan: %q", shield.settings.Tier)
	}
}
