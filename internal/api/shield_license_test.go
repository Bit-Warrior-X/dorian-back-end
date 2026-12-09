package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vue-project-backend/internal/store"
)

var shieldCatalog = append(append([]store.CatalogItem{}, testCatalog...),
	store.CatalogItem{Code: store.CatalogShieldAddon, Title: "Proxy Shield add-on", MonthlyPrice: 15, AnnualPrice: 144})

func TestPriceShieldAddonProratedToSite(t *testing.T) {
	now := time.Now().UTC()
	siteEnd := now.Add(15 * 24 * time.Hour)
	licenses := []store.License{
		{Scope: store.LicenseScopeSite, TargetID: 10, Period: periodMonth, Status: store.LicenseStatusActive, CurrentPeriodEnd: siteEnd},
		{Scope: store.LicenseScopeSite, TargetID: 11, Period: periodMonth, Status: store.LicenseStatusActive, CurrentPeriodEnd: siteEnd.Add(24 * time.Hour)},
	}
	order := store.Order{Kind: store.OrderKindAddon, Purpose: store.OrderPurposeAddon, Period: periodMonth}
	order.Details = normalizeOrderDetails(order.Purpose, store.OrderDetails{ShieldSiteIDs: []int64{10, 10, 0}})
	if got := order.Details.ShieldSiteIDs; len(got) != 1 || got[0] != 10 {
		t.Fatalf("site ids not normalized: %v", got)
	}
	if !shieldOnlyOrder(order.Details) {
		t.Fatal("shield-only order not recognised")
	}
	// Ends with site 10, not the later site 11.
	end := shieldCoTermEnd(licenses, order.Details.ShieldSiteIDs)
	if end == nil || !end.Equal(siteEnd) {
		t.Fatalf("co-term end %v, want %v", end, siteEnd)
	}
	order.Details.CoTermEnd = end
	priceOrder(&order, shieldCatalog, nil, nil, nil, now)
	if itemQty(order.Items, store.CatalogShieldAddon) != 1 || len(order.Items) != 1 {
		t.Fatalf("items %+v", order.Items)
	}
	if unit := order.Items[0].UnitPrice; unit >= 15 || unit < 6 {
		t.Fatalf("expected about half a month, got %.2f", unit)
	}

	// Only add-on orders carry Shield sites.
	if d := normalizeOrderDetails(store.OrderPurposeEdge, store.OrderDetails{ShieldSiteIDs: []int64{10}}); d.ShieldSiteIDs != nil {
		t.Fatalf("non add-on order kept shield sites: %v", d.ShieldSiteIDs)
	}
}

func TestRenewShieldLicenseUsesShieldPrice(t *testing.T) {
	order := store.Order{Kind: store.OrderKindRenewal, Purpose: store.OrderPurposeRenewal, Period: periodYear}
	renewals := []store.License{{Scope: store.LicenseScopeShield, TargetID: 10, Kind: store.LicenseKindShield}}
	priceOrder(&order, shieldCatalog, renewals, nil, nil, time.Now())
	if itemQty(order.Items, store.CatalogShieldAddon) != 1 || order.Total != 144 {
		t.Fatalf("renewal items %+v total %.2f", order.Items, order.Total)
	}
}

func TestValidateShieldAddon(t *testing.T) {
	future := time.Now().Add(30 * 24 * time.Hour)
	own := ownershipFromLicenses([]store.License{
		{Scope: store.LicenseScopeSite, TargetID: 10, Period: periodMonth, Status: store.LicenseStatusActive, CurrentPeriodEnd: future},
		{Scope: store.LicenseScopeSite, TargetID: 11, Period: periodMonth, Status: store.LicenseStatusActive, CurrentPeriodEnd: future},
		{Scope: store.LicenseScopeShield, TargetID: 11, Period: periodMonth, Status: store.LicenseStatusActive, CurrentPeriodEnd: future},
		{Scope: store.LicenseScopeSite, TargetID: 12, Period: periodMonth, Status: store.LicenseStatusExpired, CurrentPeriodEnd: future},
	})
	order := func(period string, ids ...int64) store.Order {
		return store.Order{Purpose: store.OrderPurposeAddon, Period: period, Details: store.OrderDetails{ShieldSiteIDs: ids}}
	}
	if err := validateOrderForSubmit(order(periodMonth, 10), own, nil); err != nil {
		t.Fatalf("licensed site rejected: %v", err)
	}
	for _, tc := range []struct {
		name  string
		order store.Order
		want  string
	}{
		{"already has Shield", order(periodMonth, 11), "cannot take"},
		{"expired site", order(periodMonth, 12), "cannot take"},
		{"someone else's site", order(periodMonth, 99), "cannot take"},
		{"other billing period", order(periodYear, 10), "same billing period"},
	} {
		if err := validateOrderForSubmit(tc.order, own, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v", tc.name, err)
		}
	}
}

// A customer can only turn Shield on with the add-on; turning it off, saving
// other fields of an enabled Shield, and admins are not gated.
func TestShieldEnableNeedsAddon(t *testing.T) {
	future := time.Now().Add(30 * 24 * time.Hour)
	withPanelOrders(t, guardOrders{licenses: map[string]store.License{
		"shield:9": {Scope: store.LicenseScopeShield, TargetID: 9, Status: store.LicenseStatusPastDue, CurrentPeriodEnd: future},
		"shield:8": {Scope: store.LicenseScopeShield, TargetID: 8, Status: store.LicenseStatusExpired, CurrentPeriodEnd: future},
	}})
	put := func(role string, siteID int64, shield *addonShieldStore, enabled bool) int {
		body := shield.settings
		body.Enabled = enabled
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPut, "/sites/"+itoa(siteID)+"/shield", bytes.NewReader(raw))
		r = r.WithContext(contextWithAuthPrincipal(r.Context(), AuthPrincipal{Role: role}))
		w := httptest.NewRecorder()
		if !tryHandleSiteShield(w, r, addonSiteStore{}, nil, shield, nil, nil, addonFilterStore{}, nil, nil, nil, nil, nil) {
			t.Fatal("request not handled")
		}
		return w.Code
	}
	off := func() *addonShieldStore { return &addonShieldStore{settings: store.DefaultShieldSettings()} }
	on := func() *addonShieldStore {
		s := store.DefaultShieldSettings()
		s.Enabled = true
		return &addonShieldStore{settings: s}
	}
	if code := put("User", 7, off(), true); code != http.StatusPaymentRequired {
		t.Fatalf("enable without add-on: %d", code)
	}
	if code := put("User", 8, off(), true); code != http.StatusPaymentRequired {
		t.Fatalf("enable with expired add-on: %d", code)
	}
	if code := put("User", 9, off(), true); code != http.StatusOK {
		t.Fatalf("enable with past-due add-on: %d", code)
	}
	if code := put("Admin", 7, off(), true); code != http.StatusOK {
		t.Fatalf("admin enable: %d", code)
	}
	if code := put("User", 7, on(), true); code != http.StatusOK {
		t.Fatalf("save of an already enabled Shield: %d", code)
	}
	if code := put("User", 7, on(), false); code != http.StatusOK {
		t.Fatalf("disable without add-on: %d", code)
	}
}

type shieldEndOrders struct {
	guardOrders
	saved []store.License
}

func (o *shieldEndOrders) SaveLicense(_ context.Context, license store.License) (store.License, error) {
	o.saved = append(o.saved, license)
	return license, nil
}

func TestLicenseEndTurnsShieldOff(t *testing.T) {
	enabled := func() *addonShieldStore {
		s := store.DefaultShieldSettings()
		s.Enabled = true
		return &addonShieldStore{settings: s}
	}

	// The add-on ends: Shield goes off, the site stays.
	shield := enabled()
	svc := &orderService{sites: addonSiteStore{}, l7Deps: siteL7Stores{shieldSettings: shield, shieldFilters: addonFilterStore{}}}
	svc.applyLicenseEnd(context.Background(), store.License{Scope: store.LicenseScopeShield, TargetID: 9, Status: store.LicenseStatusExpired})
	if shield.settings.Enabled {
		t.Fatal("Shield still on after its add-on expired")
	}

	// The site ends: its Shield add-on is cancelled with it and Shield goes off.
	shield = enabled()
	orders := &shieldEndOrders{guardOrders: guardOrders{licenses: map[string]store.License{
		"shield:9": {Scope: store.LicenseScopeShield, TargetID: 9, Status: store.LicenseStatusActive},
	}}}
	svc = &orderService{orders: orders, sites: addonSiteStore{}, l7Deps: siteL7Stores{shieldSettings: shield, shieldFilters: addonFilterStore{}}}
	svc.endShieldWithSite(context.Background(), 9)
	if len(orders.saved) != 1 || orders.saved[0].Status != store.LicenseStatusCancelled {
		t.Fatalf("shield license not cancelled with its site: %+v", orders.saved)
	}
	if shield.settings.Enabled {
		t.Fatal("Shield still on after its site license ended")
	}
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}
