package store

import "testing"

func TestOrderTouchesTargetIncludesRenewals(t *testing.T) {
	licenseIDs := map[int64]bool{42: true}

	renewal := Order{
		Kind: OrderKindRenewal,
		Details: OrderDetails{
			RenewLicenseIDs: []int64{42},
		},
	}
	if !orderTouchesTarget(renewal, LicenseScopeServer, 7, licenseIDs) {
		t.Fatal("renewal order should match via renewLicenseIds")
	}
	if orderTouchesTarget(renewal, LicenseScopeServer, 7, map[int64]bool{99: true}) {
		t.Fatal("renewal for a different license must not match")
	}

	edgeOrder := Order{
		Details: OrderDetails{
			Edges: []OrderEdge{{ServerID: 7}},
		},
	}
	if !orderTouchesTarget(edgeOrder, LicenseScopeServer, 7, nil) {
		t.Fatal("edge order should match by server id")
	}

	siteOrder := Order{
		Details: OrderDetails{
			Sites: []OrderSite{{SiteID: 3}},
		},
	}
	if !orderTouchesTarget(siteOrder, LicenseScopeSite, 3, nil) {
		t.Fatal("site order should match by site id")
	}
	if orderTouchesTarget(siteOrder, LicenseScopeSite, 9, nil) {
		t.Fatal("site order must not match unrelated site")
	}
}
