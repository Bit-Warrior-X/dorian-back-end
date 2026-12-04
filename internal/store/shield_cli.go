package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ShieldCLIAuditEntry records one browser-CLI command.
type ShieldCLIAuditEntry struct {
	ID        int64     `json:"id"`
	SiteID    int64     `json:"siteId"`
	UserID    int64     `json:"userId,omitempty"`
	Command   string    `json:"command"`
	Output    string    `json:"output"`
	OK        bool      `json:"ok"`
	CreatedAt time.Time `json:"createdAt"`
}

// ShieldBackup is a daily (or manual) snapshot of shield config.
type ShieldBackup struct {
	ID        int64     `json:"id"`
	SiteID    int64     `json:"siteId"`
	Label     string    `json:"label"`
	Payload   string    `json:"payload"`
	CreatedAt time.Time `json:"createdAt"`
}

// ShieldCLIStore persists CLI audit rows and rule backups.
type ShieldCLIStore interface {
	EnsureSchema(ctx context.Context) error
	Log(ctx context.Context, siteID, userID int64, command, output string, ok bool) error
	ListAudit(ctx context.Context, siteID int64, limit int) ([]ShieldCLIAuditEntry, error)
	CreateBackup(ctx context.Context, siteID int64, label, payload string) (ShieldBackup, error)
	ListBackups(ctx context.Context, siteID int64, limit int) ([]ShieldBackup, error)
	GetBackup(ctx context.Context, siteID, id int64) (ShieldBackup, error)
	PruneBackups(ctx context.Context, siteID int64, keep int) error
}

type shieldCLIStore struct {
	db *sql.DB
}

func NewShieldCLIStore(db *sql.DB) ShieldCLIStore {
	return &shieldCLIStore{db: db}
}

func (store *shieldCLIStore) EnsureSchema(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS shield_cli_audit (
			id BIGINT NOT NULL AUTO_INCREMENT,
			site_id BIGINT NOT NULL,
			user_id BIGINT NOT NULL DEFAULT 0,
			command VARCHAR(1024) NOT NULL,
			output MEDIUMTEXT NOT NULL,
			ok TINYINT(1) NOT NULL DEFAULT 1,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			KEY shield_cli_audit_site_created (site_id, created_at),
			CONSTRAINT shield_cli_audit_site_fk
				FOREIGN KEY (site_id) REFERENCES sites (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS shield_backups (
			id BIGINT NOT NULL AUTO_INCREMENT,
			site_id BIGINT NOT NULL,
			label VARCHAR(128) NOT NULL DEFAULT '',
			payload MEDIUMTEXT NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			KEY shield_backups_site_created (site_id, created_at),
			CONSTRAINT shield_backups_site_fk
				FOREIGN KEY (site_id) REFERENCES sites (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
	}
	for _, stmt := range stmts {
		if _, err := store.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (store *shieldCLIStore) Log(ctx context.Context, siteID, userID int64, command, output string, ok bool) error {
	if siteID <= 0 {
		return fmt.Errorf("invalid site id")
	}
	_, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_cli_audit (site_id, user_id, command, output, ok)
		VALUES (?, ?, ?, ?, ?)`,
		siteID, userID, strings.TrimSpace(command), output, boolToTiny(ok))
	return err
}

func (store *shieldCLIStore) ListAudit(ctx context.Context, siteID int64, limit int) ([]ShieldCLIAuditEntry, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, site_id, user_id, command, output, ok, created_at
		FROM shield_cli_audit
		WHERE site_id = ?
		ORDER BY created_at DESC, id DESC
		LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShieldCLIAuditEntry, 0)
	for rows.Next() {
		var item ShieldCLIAuditEntry
		var okInt int
		if err := rows.Scan(&item.ID, &item.SiteID, &item.UserID, &item.Command, &item.Output, &okInt, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.OK = okInt != 0
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *shieldCLIStore) CreateBackup(ctx context.Context, siteID int64, label, payload string) (ShieldBackup, error) {
	if siteID <= 0 || strings.TrimSpace(payload) == "" {
		return ShieldBackup{}, fmt.Errorf("site id and payload are required")
	}
	if strings.TrimSpace(label) == "" {
		label = time.Now().UTC().Format("2006-01-02 15:04")
	}
	res, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_backups (site_id, label, payload) VALUES (?, ?, ?)`,
		siteID, label, payload)
	if err != nil {
		return ShieldBackup{}, err
	}
	id, _ := res.LastInsertId()
	_ = store.PruneBackups(ctx, siteID, 30)
	return store.GetBackup(ctx, siteID, id)
}

func (store *shieldCLIStore) ListBackups(ctx context.Context, siteID int64, limit int) ([]ShieldBackup, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	if limit <= 0 || limit > 30 {
		limit = 30
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, site_id, label, payload, created_at
		FROM shield_backups
		WHERE site_id = ?
		ORDER BY created_at DESC, id DESC
		LIMIT ?`, siteID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShieldBackup, 0)
	for rows.Next() {
		var item ShieldBackup
		if err := rows.Scan(&item.ID, &item.SiteID, &item.Label, &item.Payload, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *shieldCLIStore) GetBackup(ctx context.Context, siteID, id int64) (ShieldBackup, error) {
	var item ShieldBackup
	err := store.db.QueryRowContext(ctx, `
		SELECT id, site_id, label, payload, created_at
		FROM shield_backups WHERE site_id = ? AND id = ?`, siteID, id).Scan(
		&item.ID, &item.SiteID, &item.Label, &item.Payload, &item.CreatedAt)
	if err == sql.ErrNoRows {
		return ShieldBackup{}, errNotFound
	}
	return item, err
}

func (store *shieldCLIStore) PruneBackups(ctx context.Context, siteID int64, keep int) error {
	if keep < 1 {
		keep = 30
	}
	_, err := store.db.ExecContext(ctx, `
		DELETE FROM shield_backups
		WHERE site_id = ?
		  AND id NOT IN (
			SELECT id FROM (
				SELECT id FROM shield_backups
				WHERE site_id = ?
				ORDER BY created_at DESC, id DESC
				LIMIT ?
			) keep_rows
		)`, siteID, siteID, keep)
	return err
}
