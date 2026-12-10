package store

import (
	"context"
	"strings"
	"time"
)

// ServerLicenseNote records that an admin set an edge's tier by hand, without an
// order. It stays until an order applies a license to the edge again, so billing
// and the edge's real tier can be told apart. The table is created with the
// order schema (orderStore.EnsureSchema).
type ServerLicenseNote struct {
	ServerID int64     `json:"serverId"`
	Tier     string    `json:"tier"`
	Reason   string    `json:"reason"`
	SetBy    string    `json:"setBy"`
	SetAt    time.Time `json:"setAt"`
}

const serverLicenseNoteReasonMax = 255

const serverLicenseNotesSchema = `CREATE TABLE IF NOT EXISTS server_license_notes (
	server_id BIGINT NOT NULL PRIMARY KEY,
	tier VARCHAR(32) NOT NULL DEFAULT '',
	reason VARCHAR(255) NOT NULL DEFAULT '',
	set_by VARCHAR(255) NOT NULL DEFAULT '',
	set_at DATETIME NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`

func (store *serverStore) SetLicenseNote(ctx context.Context, note ServerLicenseNote) error {
	reason := strings.TrimSpace(note.Reason)
	if r := []rune(reason); len(r) > serverLicenseNoteReasonMax {
		reason = string(r[:serverLicenseNoteReasonMax])
	}
	setAt := note.SetAt
	if setAt.IsZero() {
		setAt = time.Now()
	}
	_, err := store.db.ExecContext(ctx, `
		INSERT INTO server_license_notes (server_id, tier, reason, set_by, set_at)
		VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE tier = VALUES(tier), reason = VALUES(reason), set_by = VALUES(set_by), set_at = VALUES(set_at)`,
		note.ServerID, note.Tier, reason, note.SetBy, setAt.UTC())
	return err
}

func (store *serverStore) ClearLicenseNote(ctx context.Context, serverID int64) error {
	_, err := store.db.ExecContext(ctx, `DELETE FROM server_license_notes WHERE server_id = ?`, serverID)
	return err
}

func (store *serverStore) ListLicenseNotes(ctx context.Context) ([]ServerLicenseNote, error) {
	rows, err := store.db.QueryContext(ctx, `
		SELECT n.server_id, n.tier, n.reason, n.set_by, n.set_at
		FROM server_license_notes n
		JOIN servers s ON s.id = n.server_id
		ORDER BY n.server_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	notes := []ServerLicenseNote{}
	for rows.Next() {
		var note ServerLicenseNote
		if err := rows.Scan(&note.ServerID, &note.Tier, &note.Reason, &note.SetBy, &note.SetAt); err != nil {
			return nil, err
		}
		notes = append(notes, note)
	}
	return notes, rows.Err()
}
