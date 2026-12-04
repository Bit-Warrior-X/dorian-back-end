package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ShieldUserBlock is a manual Xtream/XUI username close (panel-first).
type ShieldUserBlock struct {
	ID        int64      `json:"id"`
	SiteID    int64      `json:"siteId"`
	Username  string     `json:"username"`
	Reason    string     `json:"reason,omitempty"`
	Permanent bool       `json:"permanent"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	UpdatedAt time.Time  `json:"updatedAt"`
}

// ShieldUserBlockInput creates or updates a user block.
type ShieldUserBlockInput struct {
	Username  string `json:"username"`
	Reason    string `json:"reason"`
	Permanent bool   `json:"permanent"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

// ShieldUserBlockStore manages manual user closes per site.
type ShieldUserBlockStore interface {
	EnsureSchema(ctx context.Context) error
	ListBySite(ctx context.Context, siteID int64) ([]ShieldUserBlock, error)
	Create(ctx context.Context, siteID int64, input ShieldUserBlockInput) (ShieldUserBlock, error)
	Delete(ctx context.Context, siteID, id int64) error
}

type shieldUserBlockStore struct {
	db *sql.DB
}

func NewShieldUserBlockStore(db *sql.DB) ShieldUserBlockStore {
	return &shieldUserBlockStore{db: db}
}

func (store *shieldUserBlockStore) EnsureSchema(ctx context.Context) error {
	_, err := store.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS shield_user_blocks (
			id BIGINT NOT NULL AUTO_INCREMENT,
			site_id BIGINT NOT NULL,
			username VARCHAR(255) NOT NULL,
			reason VARCHAR(512) NOT NULL DEFAULT '',
			permanent TINYINT(1) NOT NULL DEFAULT 0,
			expires_at DATETIME NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			UNIQUE KEY shield_user_blocks_site_user (site_id, username),
			CONSTRAINT shield_user_blocks_site_fk
				FOREIGN KEY (site_id) REFERENCES sites (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`)
	return err
}

func (store *shieldUserBlockStore) ListBySite(ctx context.Context, siteID int64) ([]ShieldUserBlock, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, site_id, username, reason, permanent, expires_at, created_at, updated_at
		FROM shield_user_blocks
		WHERE site_id = ?
		ORDER BY updated_at DESC, id DESC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ShieldUserBlock, 0)
	for rows.Next() {
		item, err := scanShieldUserBlock(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *shieldUserBlockStore) Create(ctx context.Context, siteID int64, input ShieldUserBlockInput) (ShieldUserBlock, error) {
	username := strings.TrimSpace(input.Username)
	if siteID <= 0 || username == "" {
		return ShieldUserBlock{}, fmt.Errorf("site id and username are required")
	}
	reason := strings.TrimSpace(input.Reason)
	permanent := input.Permanent
	var expires any
	if !permanent && input.ExpiresAt != nil {
		expires = input.ExpiresAt.UTC()
	}

	res, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_user_blocks (site_id, username, reason, permanent, expires_at)
		VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			reason = VALUES(reason),
			permanent = VALUES(permanent),
			expires_at = VALUES(expires_at)`,
		siteID, username, reason, boolToTiny(permanent), expires)
	if err != nil {
		return ShieldUserBlock{}, err
	}
	id, _ := res.LastInsertId()
	if id == 0 {
		// Updated existing unique row — look it up.
		var existingID int64
		err := store.db.QueryRowContext(ctx, `
			SELECT id FROM shield_user_blocks WHERE site_id = ? AND username = ?`, siteID, username).Scan(&existingID)
		if err != nil {
			return ShieldUserBlock{}, err
		}
		id = existingID
	}
	return store.get(ctx, siteID, id)
}

func (store *shieldUserBlockStore) Delete(ctx context.Context, siteID, id int64) error {
	if siteID <= 0 || id <= 0 {
		return fmt.Errorf("invalid id")
	}
	res, err := store.db.ExecContext(ctx, `
		DELETE FROM shield_user_blocks WHERE site_id = ? AND id = ?`, siteID, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errNotFound
	}
	return nil
}

func (store *shieldUserBlockStore) get(ctx context.Context, siteID, id int64) (ShieldUserBlock, error) {
	row := store.db.QueryRowContext(ctx, `
		SELECT id, site_id, username, reason, permanent, expires_at, created_at, updated_at
		FROM shield_user_blocks
		WHERE site_id = ? AND id = ?`, siteID, id)
	return scanShieldUserBlock(row)
}

type shieldUserBlockScanner interface {
	Scan(dest ...any) error
}

func scanShieldUserBlock(row shieldUserBlockScanner) (ShieldUserBlock, error) {
	var item ShieldUserBlock
	var expires sql.NullTime
	var permanent int
	if err := row.Scan(
		&item.ID,
		&item.SiteID,
		&item.Username,
		&item.Reason,
		&permanent,
		&expires,
		&item.CreatedAt,
		&item.UpdatedAt,
	); err != nil {
		if err == sql.ErrNoRows {
			return ShieldUserBlock{}, errNotFound
		}
		return ShieldUserBlock{}, err
	}
	item.Permanent = permanent != 0
	if expires.Valid {
		t := expires.Time
		item.ExpiresAt = &t
	}
	return item, nil
}

func boolToTiny(v bool) int {
	if v {
		return 1
	}
	return 0
}
