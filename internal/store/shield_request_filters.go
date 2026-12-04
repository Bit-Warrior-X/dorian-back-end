package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ShieldRequestFilter is a panel-side request filter rule (edge apply later).
type ShieldRequestFilter struct {
	ID          int64     `json:"id"`
	SiteID      int64     `json:"siteId"`
	Name        string    `json:"name"`
	Enabled     bool      `json:"enabled"`
	DryRun      bool      `json:"dryRun"`
	MatchField  string    `json:"matchField"` // user_agent | referrer | path | query | method | empty_ua
	MatchOp     string    `json:"matchOp"`    // regex | equals | contains | empty
	MatchValue  string    `json:"matchValue"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// ShieldRequestFilterInput creates/updates a filter.
type ShieldRequestFilterInput struct {
	Name        string `json:"name"`
	Enabled     *bool  `json:"enabled"`
	DryRun      *bool  `json:"dryRun"`
	MatchField  string `json:"matchField"`
	MatchOp     string `json:"matchOp"`
	MatchValue  string `json:"matchValue"`
	Description string `json:"description"`
}

// ShieldRequestFilterStore persists per-site request filters.
type ShieldRequestFilterStore interface {
	EnsureSchema(ctx context.Context) error
	ListBySite(ctx context.Context, siteID int64) ([]ShieldRequestFilter, error)
	Create(ctx context.Context, siteID int64, input ShieldRequestFilterInput) (ShieldRequestFilter, error)
	Update(ctx context.Context, siteID, id int64, input ShieldRequestFilterInput) (ShieldRequestFilter, error)
	Delete(ctx context.Context, siteID, id int64) error
}

type shieldRequestFilterStore struct {
	db *sql.DB
}

func NewShieldRequestFilterStore(db *sql.DB) ShieldRequestFilterStore {
	return &shieldRequestFilterStore{db: db}
}

func (store *shieldRequestFilterStore) EnsureSchema(ctx context.Context) error {
	_, err := store.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS shield_request_filters (
			id BIGINT NOT NULL AUTO_INCREMENT,
			site_id BIGINT NOT NULL,
			name VARCHAR(128) NOT NULL DEFAULT '',
			enabled TINYINT(1) NOT NULL DEFAULT 1,
			dry_run TINYINT(1) NOT NULL DEFAULT 1,
			match_field VARCHAR(32) NOT NULL,
			match_op VARCHAR(32) NOT NULL,
			match_value VARCHAR(1024) NOT NULL DEFAULT '',
			description VARCHAR(512) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			KEY shield_request_filters_site (site_id),
			CONSTRAINT shield_request_filters_site_fk
				FOREIGN KEY (site_id) REFERENCES sites (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`)
	return err
}

func (store *shieldRequestFilterStore) ListBySite(ctx context.Context, siteID int64) ([]ShieldRequestFilter, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, site_id, name, enabled, dry_run, match_field, match_op, match_value, description, created_at, updated_at
		FROM shield_request_filters
		WHERE site_id = ?
		ORDER BY id ASC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShieldRequestFilter, 0)
	for rows.Next() {
		item, err := scanRequestFilter(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *shieldRequestFilterStore) Create(ctx context.Context, siteID int64, input ShieldRequestFilterInput) (ShieldRequestFilter, error) {
	if siteID <= 0 {
		return ShieldRequestFilter{}, fmt.Errorf("invalid site id")
	}
	field, op, value, err := normalizeFilterMatch(input.MatchField, input.MatchOp, input.MatchValue)
	if err != nil {
		return ShieldRequestFilter{}, err
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	dryRun := true
	if input.DryRun != nil {
		dryRun = *input.DryRun
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = field + " " + op
	}
	res, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_request_filters
			(site_id, name, enabled, dry_run, match_field, match_op, match_value, description)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		siteID, name, boolToTiny(enabled), boolToTiny(dryRun), field, op, value, strings.TrimSpace(input.Description))
	if err != nil {
		return ShieldRequestFilter{}, err
	}
	id, _ := res.LastInsertId()
	return store.get(ctx, siteID, id)
}

func (store *shieldRequestFilterStore) Update(ctx context.Context, siteID, id int64, input ShieldRequestFilterInput) (ShieldRequestFilter, error) {
	current, err := store.get(ctx, siteID, id)
	if err != nil {
		return ShieldRequestFilter{}, err
	}
	field := current.MatchField
	op := current.MatchOp
	value := current.MatchValue
	if strings.TrimSpace(input.MatchField) != "" || strings.TrimSpace(input.MatchOp) != "" || input.MatchValue != "" {
		field, op, value, err = normalizeFilterMatch(
			coalesce(input.MatchField, current.MatchField),
			coalesce(input.MatchOp, current.MatchOp),
			coalesce(input.MatchValue, current.MatchValue),
		)
		if err != nil {
			return ShieldRequestFilter{}, err
		}
	}
	enabled := current.Enabled
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	dryRun := current.DryRun
	if input.DryRun != nil {
		dryRun = *input.DryRun
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = current.Name
	}
	desc := strings.TrimSpace(input.Description)
	if desc == "" {
		desc = current.Description
	}
	_, err = store.db.ExecContext(ctx, `
		UPDATE shield_request_filters
		SET name = ?, enabled = ?, dry_run = ?, match_field = ?, match_op = ?, match_value = ?, description = ?
		WHERE site_id = ? AND id = ?`,
		name, boolToTiny(enabled), boolToTiny(dryRun), field, op, value, desc, siteID, id)
	if err != nil {
		return ShieldRequestFilter{}, err
	}
	return store.get(ctx, siteID, id)
}

func (store *shieldRequestFilterStore) Delete(ctx context.Context, siteID, id int64) error {
	res, err := store.db.ExecContext(ctx, `
		DELETE FROM shield_request_filters WHERE site_id = ? AND id = ?`, siteID, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errNotFound
	}
	return nil
}

func (store *shieldRequestFilterStore) get(ctx context.Context, siteID, id int64) (ShieldRequestFilter, error) {
	row := store.db.QueryRowContext(ctx, `
		SELECT id, site_id, name, enabled, dry_run, match_field, match_op, match_value, description, created_at, updated_at
		FROM shield_request_filters WHERE site_id = ? AND id = ?`, siteID, id)
	return scanRequestFilter(row)
}

func scanRequestFilter(row shieldRowScanner) (ShieldRequestFilter, error) {
	var item ShieldRequestFilter
	var enabled, dryRun int
	if err := row.Scan(
		&item.ID, &item.SiteID, &item.Name, &enabled, &dryRun,
		&item.MatchField, &item.MatchOp, &item.MatchValue, &item.Description,
		&item.CreatedAt, &item.UpdatedAt,
	); err != nil {
		if err == sql.ErrNoRows {
			return ShieldRequestFilter{}, errNotFound
		}
		return ShieldRequestFilter{}, err
	}
	item.Enabled = enabled != 0
	item.DryRun = dryRun != 0
	return item, nil
}

func normalizeFilterMatch(field, op, value string) (string, string, string, error) {
	field = strings.ToLower(strings.TrimSpace(field))
	op = strings.ToLower(strings.TrimSpace(op))
	value = strings.TrimSpace(value)
	switch field {
	case "user_agent", "referrer", "path", "query", "method", "empty_ua":
	default:
		return "", "", "", fmt.Errorf("unsupported matchField")
	}
	switch op {
	case "regex", "equals", "contains", "empty":
	default:
		return "", "", "", fmt.Errorf("unsupported matchOp")
	}
	if field == "empty_ua" {
		op = "empty"
		value = ""
	}
	if op != "empty" && value == "" {
		return "", "", "", fmt.Errorf("matchValue is required")
	}
	return field, op, value, nil
}
