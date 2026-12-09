package store

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

// A site holds its site license and its Proxy Shield add-on side by side; the
// add-on is named after the site, and the catalog offers it.
//
//	DORIAN_TEST_MYSQL_DSN='root@unix(/path/to/sock)/paneltest?parseTime=true' go test ./internal/store -run ShieldLicense
func TestShieldLicenseBesideSiteLicense(t *testing.T) {
	dsn := os.Getenv("DORIAN_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("set DORIAN_TEST_MYSQL_DSN to a throwaway database with schema.sql loaded")
	}
	ctx := context.Background()
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := NewOrderStore(db, nil).(*orderStore)
	if err := s.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	res, err := db.ExecContext(ctx, `INSERT INTO sites (domain) VALUES ('shield-license-test.example')`)
	if err != nil {
		t.Fatalf("insert site: %v", err)
	}
	siteID, _ := res.LastInsertId()
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM licenses WHERE target_id = ? AND scope IN ('site', 'shield')`, siteID)
		_, _ = db.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, siteID)
	})

	end := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	if _, err := s.SaveLicense(ctx, License{UserID: 7, Scope: LicenseScopeSite, TargetID: siteID, Kind: LicenseKindSiteOwn, Period: "month", Status: LicenseStatusActive, CurrentPeriodEnd: end}); err != nil {
		t.Fatalf("save site license: %v", err)
	}
	shield, err := s.SaveLicense(ctx, License{UserID: 7, Scope: LicenseScopeShield, TargetID: siteID, Kind: LicenseKindShield, Period: "month", Status: LicenseStatusActive, CurrentPeriodEnd: end})
	if err != nil {
		t.Fatalf("save shield license: %v", err)
	}
	if shield.Scope != LicenseScopeShield || shield.Kind != LicenseKindShield || shield.TargetName != "shield-license-test.example" {
		t.Fatalf("shield license %+v", shield)
	}
	site, err := s.LicenseFor(ctx, LicenseScopeSite, siteID)
	if err != nil || site.Kind != LicenseKindSiteOwn || site.ID == shield.ID {
		t.Fatalf("site license %+v, %v", site, err)
	}

	catalog, err := s.ListCatalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range catalog {
		if item.Code == CatalogShieldAddon {
			found = item.MonthlyPrice > 0 && item.AnnualPrice > 0
		}
	}
	if !found {
		t.Fatal("catalog has no priced Proxy Shield add-on")
	}
}
