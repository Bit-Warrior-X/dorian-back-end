package store

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
)

// TestServerLicenseNotes: a by-hand tier note is saved, overwritten by the next
// one, cut to 255 characters, dropped by Clear, and never listed for a deleted edge.
func TestServerLicenseNotes(t *testing.T) {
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
	if _, err := db.ExecContext(ctx, serverLicenseNotesSchema); err != nil {
		t.Fatal(err)
	}
	servers := NewServerStore(db, nil)
	edge, err := servers.Create(ctx, ServerInput{Name: "note-edge", IP: "192.0.2.77", LicenseType: "L7"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = servers.ClearLicenseNote(ctx, edge.ID)
		_ = servers.Delete(ctx, edge.ID)
	})

	find := func() (ServerLicenseNote, bool) {
		t.Helper()
		notes, err := servers.ListLicenseNotes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, note := range notes {
			if note.ServerID == edge.ID {
				return note, true
			}
		}
		return ServerLicenseNote{}, false
	}

	if err := servers.SetLicenseNote(ctx, ServerLicenseNote{ServerID: edge.ID, Tier: "Unified", Reason: "  outage credit  ", SetBy: "Admin A"}); err != nil {
		t.Fatal(err)
	}
	note, ok := find()
	if !ok || note.Tier != "Unified" || note.Reason != "outage credit" || note.SetBy != "Admin A" || note.SetAt.IsZero() {
		t.Fatalf("after set: %+v ok=%v", note, ok)
	}

	long := strings.Repeat("é", 300)
	if err := servers.SetLicenseNote(ctx, ServerLicenseNote{ServerID: edge.ID, Tier: "L4", Reason: long, SetBy: "Admin B"}); err != nil {
		t.Fatal(err)
	}
	note, _ = find()
	if note.Tier != "L4" || note.SetBy != "Admin B" || len([]rune(note.Reason)) != 255 {
		t.Fatalf("after overwrite: tier=%q by=%q reason runes=%d", note.Tier, note.SetBy, len([]rune(note.Reason)))
	}

	if err := servers.ClearLicenseNote(ctx, edge.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := find(); ok {
		t.Fatal("note still listed after Clear")
	}

	// A note left behind by a deleted edge is not listed.
	if err := servers.SetLicenseNote(ctx, ServerLicenseNote{ServerID: edge.ID, Tier: "L4", Reason: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM servers WHERE id = ?`, edge.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := find(); ok {
		t.Fatal("note listed for a deleted edge")
	}
}
