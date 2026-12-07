package store

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

// TestMigrateLicenseLayers runs the one-row-per-layer migration against a real
// MariaDB holding the panel schema. It needs a throwaway database, because it
// rewrites the licenses and orders tables:
//
//	DORIAN_TEST_MYSQL_DSN='root@unix(/path/to/sock)/paneltest?parseTime=true' go test ./internal/store -run MigrateLicenseLayers
func TestMigrateLicenseLayers(t *testing.T) {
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
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	for _, table := range []string{"license_events", "licenses", "order_payments", "order_items", "orders"} {
		exec("DROP TABLE IF EXISTS " + table)
	}
	s := NewOrderStore(db, nil).(*orderStore)
	// The first run creates the order tables; then put licenses back in the
	// pre-split shape (one row per edge, unique on scope + target).
	if err := s.EnsureSchema(ctx); err != nil {
		t.Fatalf("first EnsureSchema: %v", err)
	}
	exec("DELETE FROM licenses")
	exec("ALTER TABLE licenses DROP INDEX uq_licenses_target_layer")
	exec("ALTER TABLE licenses DROP COLUMN layer")
	exec("ALTER TABLE licenses ADD UNIQUE KEY uq_licenses_target (scope, target_id)")

	end := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	insert := func(scope string, target int64, kind, status string, renewal any) int64 {
		t.Helper()
		res, err := db.ExecContext(ctx, `
			INSERT INTO licenses (user_id, order_id, scope, target_id, kind, period, status, current_period_end, renewal_order_id, cancel_at_period_end)
			VALUES (7, 3, ?, ?, ?, 'month', ?, ?, ?, 1)`, scope, target, kind, status, end, renewal)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	renewal, err := s.Create(ctx, Order{UserID: 7, Kind: OrderKindRenewal, Purpose: OrderPurposeRenewal, Period: "month",
		Status: OrderStatusAwaitingPayment, Total: 349})
	if err != nil {
		t.Fatalf("create renewal order: %v", err)
	}
	unifiedID := insert("server", 10, "Unified", "past_due", renewal.ID)
	l4ID := insert("server", 11, "L4", "active", nil)
	l7ID := insert("server", 12, "L7", "expired", nil)
	siteID := insert("site", 10, "SITE_OWN", "active", renewal.ID)
	renewal.Details.RenewLicenseIDs = []int64{unifiedID, siteID}
	if err := s.Save(ctx, renewal); err != nil {
		t.Fatalf("save renewal order: %v", err)
	}

	for run := 1; run <= 2; run++ { // the second run must change nothing
		if err := s.EnsureSchema(ctx); err != nil {
			t.Fatalf("EnsureSchema run %d: %v", run, err)
		}
	}

	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM licenses`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 5 {
		t.Fatalf("licenses = %d rows, want 5 (Unified split into two)", count)
	}
	check := func(serverID int64, layer, kind, status string, id int64) License {
		t.Helper()
		got, err := s.EdgeLicense(ctx, serverID, layer)
		if err != nil {
			t.Fatalf("edge %d %s: %v", serverID, layer, err)
		}
		if got.Kind != kind || got.Status != status || got.UserID != 7 || got.OrderID == nil || *got.OrderID != 3 ||
			!got.CurrentPeriodEnd.Equal(end) || got.Period != "month" || !got.CancelAtEnd {
			t.Errorf("edge %d %s: got %+v", serverID, layer, got)
		}
		if id != 0 && got.ID != id {
			t.Errorf("edge %d %s: id %d, want %d (row kept)", serverID, layer, got.ID, id)
		}
		return got
	}
	check(10, LicenseLayerL7, LicenseKindL7, LicenseStatusPastDue, unifiedID)
	newL4 := check(10, LicenseLayerL4, LicenseKindL4, LicenseStatusPastDue, 0)
	if newL4.RenewalOrderID == nil || *newL4.RenewalOrderID != renewal.ID {
		t.Errorf("new L4 row renewal order = %v, want %d", newL4.RenewalOrderID, renewal.ID)
	}
	check(11, LicenseLayerL4, LicenseKindL4, LicenseStatusActive, l4ID)
	check(12, LicenseLayerL7, LicenseKindL7, LicenseStatusExpired, l7ID)
	if _, err := s.EdgeLicense(ctx, 11, LicenseLayerL7); !IsNotFound(err) {
		t.Errorf("edge 11 should have no L7 row, got err=%v", err)
	}
	if site, err := s.LicenseFor(ctx, LicenseScopeSite, 10); err != nil || site.ID != siteID || site.Layer != "" {
		t.Errorf("site license: %+v, %v", site, err)
	}

	order, err := s.Get(ctx, renewal.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int64]bool{unifiedID: true, siteID: true, newL4.ID: true}
	if len(order.Details.RenewLicenseIDs) != len(want) {
		t.Fatalf("renewal order licenses = %v, want %v", order.Details.RenewLicenseIDs, want)
	}
	for _, id := range order.Details.RenewLicenseIDs {
		if !want[id] {
			t.Fatalf("renewal order licenses = %v, want %v", order.Details.RenewLicenseIDs, want)
		}
	}

	// One row per layer is now enforced, and a second layer is accepted.
	if _, err := db.ExecContext(ctx, `INSERT INTO licenses (scope, target_id, layer, kind, current_period_end) VALUES ('server', 11, 'l4', 'L4', ?)`, end); err == nil {
		t.Error("duplicate L4 row for edge 11 was accepted")
	}
	added, err := s.SaveLicense(ctx, License{UserID: 7, Scope: LicenseScopeServer, TargetID: 11, Kind: LicenseKindL7,
		Period: "month", Status: LicenseStatusActive, CurrentPeriodEnd: end})
	if err != nil || added.Layer != LicenseLayerL7 {
		t.Fatalf("add L7 layer to edge 11: %+v, %v", added, err)
	}
	if _, err := s.SaveLicense(ctx, License{Scope: LicenseScopeServer, TargetID: 11, Kind: LicenseKindUnified, CurrentPeriodEnd: end}); err == nil {
		t.Error("SaveLicense accepted a Unified edge license")
	}
	if _, err := s.LicenseFor(ctx, LicenseScopeServer, 11); err == nil {
		t.Error("LicenseFor accepted the server scope")
	}
}

// TestMigrateLegacyLicensesByLayer: the first-ever start builds edge licenses
// from servers.license_type, one row per layer the edge runs.
func TestMigrateLegacyLicensesByLayer(t *testing.T) {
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
	for _, stmt := range []string{
		"DROP TABLE IF EXISTS license_events", "DROP TABLE IF EXISTS licenses", "DROP TABLE IF EXISTS order_payments",
		"DROP TABLE IF EXISTS order_items", "DROP TABLE IF EXISTS orders",
		"DELETE FROM site_servers", "DELETE FROM sites", "DELETE FROM servers",
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	types := map[int64]string{21: "L4", 22: "L7", 23: "Unified", 24: "Trial"}
	for id, lt := range types {
		if _, err := db.ExecContext(ctx, `INSERT INTO servers (id, name, ip, license_type) VALUES (?, ?, ?, ?)`,
			id, "edge", "192.0.2."+lt, lt); err != nil {
			t.Fatalf("insert server %d: %v", id, err)
		}
	}
	s := NewOrderStore(db, nil).(*orderStore)
	if err := s.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	want := map[int64]string{21: "l4", 22: "l7", 23: "l4+l7", 24: "l4+l7"}
	for id, layers := range want {
		licenses, err := s.EdgeLicenses(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, license := range licenses {
			if got != "" {
				got += "+"
			}
			got += license.Layer
			if LicenseLayerForKind(license.Kind) != license.Layer {
				t.Errorf("edge %d: kind %q on layer %q", id, license.Kind, license.Layer)
			}
		}
		if got != layers {
			t.Errorf("edge %d (%s): layers %q, want %q", id, types[id], got, layers)
		}
	}
}
