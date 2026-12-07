package store

import (
	"context"
	"database/sql"
	"os"
	"testing"

	_ "github.com/go-sql-driver/mysql"
)

// TestL4ConfigOnlyForL4Edges: after the insert trigger is dropped, only edges
// whose license includes L4 get an l4_ddos_defense row; an edge gets one when
// its license gains L4 or when its L4 config is first saved. Needs a throwaway
// database with schema.sql loaded (see TestMigrateLicenseLayers).
func TestL4ConfigOnlyForL4Edges(t *testing.T) {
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
	l4 := NewL4Store(db)
	servers := NewServerStore(db, nil)
	for run := 1; run <= 2; run++ { // dropping an absent trigger must not fail
		if err := l4.EnsureSchema(ctx); err != nil {
			t.Fatalf("EnsureSchema run %d: %v", run, err)
		}
	}
	hasRow := func(serverID int64) bool {
		t.Helper()
		var id sql.NullInt64
		if err := db.QueryRowContext(ctx, `SELECT l4_id FROM servers WHERE id = ?`, serverID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id.Valid && id.Int64 > 0
	}
	create := func(name, licenseType string) int64 {
		t.Helper()
		created, err := servers.Create(ctx, ServerInput{Name: name, IP: "192.0.2." + name, LicenseType: licenseType})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return created.ID
	}

	for lt, want := range map[string]bool{"L4": true, "Unified": true, "Trial": true, "L7": false} {
		id := create("e"+lt, lt)
		if got := hasRow(id); got != want {
			t.Errorf("new %s edge: L4 config row = %v, want %v", lt, got, want)
		}
	}

	// An L7 edge that gains L4 (license reissued as Unified) gets its row.
	upgraded := create("up", "L7")
	if err := servers.UpdateDeploymentData(ctx, upgraded, "", "", "Unified", "", "", nil, "", "", ""); err != nil {
		t.Fatal(err)
	}
	if !hasRow(upgraded) {
		t.Error("edge reissued as Unified has no L4 config row")
	}

	// Saving L4 config creates the row if it is still missing, once.
	lazy := create("lazy", "L7")
	if _, err := l4.GetByServerID(ctx, lazy); !IsNotFound(err) {
		t.Fatalf("L7 edge L4 config: want not found, got %v", err)
	}
	cfg := L4Config{Dev: "eth0"}
	if err := l4.UpdateByServerID(ctx, lazy, cfg); err != nil {
		t.Fatalf("UpdateByServerID on an edge without a row: %v", err)
	}
	var first int64
	_ = db.QueryRowContext(ctx, `SELECT l4_id FROM servers WHERE id = ?`, lazy).Scan(&first)
	if err := l4.EnsureForServer(ctx, lazy); err != nil {
		t.Fatal(err)
	}
	var second int64
	_ = db.QueryRowContext(ctx, `SELECT l4_id FROM servers WHERE id = ?`, lazy).Scan(&second)
	if first == 0 || first != second {
		t.Errorf("L4 config row id changed or missing: %d then %d", first, second)
	}
	if got, err := l4.GetByServerID(ctx, lazy); err != nil || got.Dev != "eth0" {
		t.Errorf("saved L4 config: %+v, %v", got, err)
	}
}
