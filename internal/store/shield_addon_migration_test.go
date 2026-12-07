package store

import (
	"context"
	"database/sql"
	"os"
	"sort"
	"testing"

	_ "github.com/go-sql-driver/mysql"
)

// TestMigrateShieldAddonFields: rows saved before Shield became an opt-in
// add-on get enabled/profile; legacy (no serviceType) and streaming rows keep
// Shield on, general/website/api rows get it off, and their own settings are
// kept. A second run changes nothing. Needs a throwaway database with
// schema.sql loaded (see TestMigrateLicenseLayers).
func TestMigrateShieldAddonFields(t *testing.T) {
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
	if _, err := db.ExecContext(ctx, `DELETE FROM shield_settings`); err != nil {
		t.Fatal(err)
	}
	docs := map[string]string{
		"legacy.example":    `{"scanTrapEnabled":true,"sharingEnabled":true}`,
		"streaming.example": `{"serviceType":"streaming","scanTrapEnabled":false}`,
		"web.example":       `{"serviceType":"website","scanTrapEnabled":true,"maintenanceMode":true}`,
		"done.example":      `{"serviceType":"general","enabled":true,"profile":"xtream"}`,
	}
	ids := map[string]int64{}
	for domain, doc := range docs {
		res, err := db.ExecContext(ctx, `INSERT INTO sites (domain) VALUES (?)`, domain)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		ids[domain] = id
		if _, err := db.ExecContext(ctx, `INSERT INTO shield_settings (site_id, settings_json) VALUES (?, ?)`, id, doc); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for _, id := range ids {
			db.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, id)
		}
	}()

	shield := NewShieldSettingsStore(db)
	TakeShieldAddonMigratedSites()
	if err := shield.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	got := TakeShieldAddonMigratedSites()
	sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
	want := []int64{ids["legacy.example"], ids["streaming.example"], ids["web.example"]}
	sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
	if len(got) != len(want) {
		t.Fatalf("migrated %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("migrated %v, want %v", got, want)
		}
	}

	check := func(domain string, enabled, trap, maint bool) {
		t.Helper()
		s, err := shield.Get(ctx, ids[domain])
		if err != nil {
			t.Fatal(err)
		}
		if s.Enabled != enabled || s.Profile != ShieldProfileXtream || s.ScanTrapEnabled != trap || s.MaintenanceMode != maint {
			t.Fatalf("%s: enabled=%v profile=%q trap=%v maint=%v", domain, s.Enabled, s.Profile, s.ScanTrapEnabled, s.MaintenanceMode)
		}
	}
	check("legacy.example", true, true, false)
	check("streaming.example", true, false, false)
	check("web.example", false, true, true)
	check("done.example", true, false, false)

	if err := shield.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if again := TakeShieldAddonMigratedSites(); len(again) != 0 {
		t.Fatalf("second run migrated %v", again)
	}
}
