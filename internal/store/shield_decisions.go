package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ShieldDecision is a per-request (or sampled) refuse/allow decision for Logs.
type ShieldDecision struct {
	ID        int64     `json:"id"`
	SiteID    int64     `json:"siteId"`
	ServerID  int64     `json:"serverId,omitempty"`
	IP        string    `json:"ip"`
	Username  string    `json:"username,omitempty"`
	Decision  string    `json:"decision"` // ban | country | asn | filter | sharing | nettype | trap | allow | …
	DryRun    bool      `json:"dryRun"`
	Path      string    `json:"path,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// ShieldDecisionInput is the ingest payload.
type ShieldDecisionInput struct {
	SiteID   int64  `json:"siteId"`
	IP       string `json:"ip"`
	Username string `json:"username"`
	Decision string `json:"decision"`
	DryRun   bool   `json:"dryRun"`
	Path     string `json:"path"`
	Detail   string `json:"detail"`
}

// ShieldDecisionStore persists decision log rows.
type ShieldDecisionStore interface {
	EnsureSchema(ctx context.Context) error
	List(ctx context.Context, siteID int64, filter ShieldDecisionFilter) ([]ShieldDecision, error)
	Create(ctx context.Context, serverID int64, input ShieldDecisionInput) (ShieldDecision, error)
	// Summary counts decisions per kind over the last `hours`. dryRun selects
	// enforced rows (false) or dry-run matches (true); the two are never mixed.
	Summary(ctx context.Context, siteID int64, hours int, dryRun bool) (map[string]int64, error)
	TopIPs(ctx context.Context, siteID int64, hours, limit int) ([]ShieldDecisionIP, error)
}

// ShieldDecisionFilter narrows the decision log. DryRun nil returns both kinds.
type ShieldDecisionFilter struct {
	IP          string
	Decision    string
	BlockedOnly bool
	DryRun      *bool
	Hours       int
	Limit       int
}

// ShieldDecisionIP ranks client IPs by enforced refusals.
type ShieldDecisionIP struct {
	IP       string    `json:"ip"`
	Count    int64     `json:"count"`
	Decision string    `json:"decision"`
	LastSeen time.Time `json:"lastSeen"`
}

// ClampShieldHours keeps report windows between 1 hour and 30 days.
func ClampShieldHours(hours int) int {
	if hours <= 0 {
		return 24
	}
	if hours > 720 {
		return 720
	}
	return hours
}

type shieldDecisionStore struct {
	db *sql.DB
}

func NewShieldDecisionStore(db *sql.DB) ShieldDecisionStore {
	return &shieldDecisionStore{db: db}
}

func (store *shieldDecisionStore) EnsureSchema(ctx context.Context) error {
	_, err := store.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS shield_decisions (
			id BIGINT NOT NULL AUTO_INCREMENT,
			site_id BIGINT NOT NULL,
			server_id BIGINT NOT NULL DEFAULT 0,
			ip VARCHAR(64) NOT NULL,
			username VARCHAR(255) NOT NULL DEFAULT '',
			decision VARCHAR(64) NOT NULL,
			dry_run TINYINT(1) NOT NULL DEFAULT 0,
			path VARCHAR(1024) NOT NULL DEFAULT '',
			detail VARCHAR(512) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			KEY shield_decisions_site_created (site_id, created_at),
			KEY shield_decisions_site_ip (site_id, ip),
			CONSTRAINT shield_decisions_site_fk
				FOREIGN KEY (site_id) REFERENCES sites (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`)
	return err
}

func (store *shieldDecisionStore) List(ctx context.Context, siteID int64, filter ShieldDecisionFilter) ([]ShieldDecision, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args := []any{siteID}
	query := `
		SELECT id, site_id, server_id, ip, username, decision, dry_run, path, detail, created_at
		FROM shield_decisions
		WHERE site_id = ?`
	if filter.Hours > 0 {
		query += ` AND created_at >= (NOW() - INTERVAL ? HOUR)`
		args = append(args, ClampShieldHours(filter.Hours))
	}
	if ip := strings.TrimSpace(filter.IP); ip != "" {
		query += ` AND ip = ?`
		args = append(args, ip)
	}
	if decision := strings.ToLower(strings.TrimSpace(filter.Decision)); decision != "" {
		query += ` AND decision = ?`
		args = append(args, decision)
	}
	if filter.BlockedOnly {
		query += ` AND decision <> 'allow'`
	}
	if filter.DryRun != nil {
		query += ` AND dry_run = ?`
		args = append(args, boolToTiny(*filter.DryRun))
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := store.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShieldDecision, 0)
	for rows.Next() {
		var item ShieldDecision
		var dry int
		if err := rows.Scan(
			&item.ID, &item.SiteID, &item.ServerID, &item.IP, &item.Username,
			&item.Decision, &dry, &item.Path, &item.Detail, &item.CreatedAt,
		); err != nil {
			return nil, err
		}
		item.DryRun = dry != 0
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *shieldDecisionStore) Create(ctx context.Context, serverID int64, input ShieldDecisionInput) (ShieldDecision, error) {
	ip := strings.TrimSpace(input.IP)
	decision := strings.ToLower(strings.TrimSpace(input.Decision))
	if input.SiteID <= 0 || ip == "" || decision == "" {
		return ShieldDecision{}, fmt.Errorf("site id, ip, and decision are required")
	}
	res, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_decisions
			(site_id, server_id, ip, username, decision, dry_run, path, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		input.SiteID, serverID, ip, strings.TrimSpace(input.Username), decision,
		boolToTiny(input.DryRun), strings.TrimSpace(input.Path), strings.TrimSpace(input.Detail))
	if err != nil {
		return ShieldDecision{}, err
	}
	id, _ := res.LastInsertId()
	var item ShieldDecision
	var dry int
	err = store.db.QueryRowContext(ctx, `
		SELECT id, site_id, server_id, ip, username, decision, dry_run, path, detail, created_at
		FROM shield_decisions WHERE id = ?`, id).Scan(
		&item.ID, &item.SiteID, &item.ServerID, &item.IP, &item.Username,
		&item.Decision, &dry, &item.Path, &item.Detail, &item.CreatedAt)
	item.DryRun = dry != 0
	return item, err
}

func (store *shieldDecisionStore) Summary(ctx context.Context, siteID int64, hours int, dryRun bool) (map[string]int64, error) {
	out := map[string]int64{}
	if siteID <= 0 {
		return out, fmt.Errorf("invalid site id")
	}
	// TIMESTAMP columns compare in the session time zone, so use NOW() rather than UTC_TIMESTAMP().
	rows, err := store.db.QueryContext(ctx, `
		SELECT decision, COUNT(*) AS c
		FROM shield_decisions
		WHERE site_id = ? AND dry_run = ? AND created_at >= (NOW() - INTERVAL ? HOUR)
		GROUP BY decision`, siteID, boolToTiny(dryRun), ClampShieldHours(hours))
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var decision string
		var count int64
		if err := rows.Scan(&decision, &count); err != nil {
			return out, err
		}
		out[decision] = count
	}
	return out, rows.Err()
}

func (store *shieldDecisionStore) TopIPs(ctx context.Context, siteID int64, hours, limit int) ([]ShieldDecisionIP, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT ip, COUNT(*) AS c,
			SUBSTRING_INDEX(GROUP_CONCAT(decision ORDER BY created_at DESC SEPARATOR ','), ',', 1) AS last_decision,
			MAX(created_at) AS last_seen
		FROM shield_decisions
		WHERE site_id = ? AND dry_run = 0 AND decision <> 'allow'
			AND created_at >= (NOW() - INTERVAL ? HOUR)
		GROUP BY ip
		ORDER BY c DESC, last_seen DESC
		LIMIT ?`, siteID, ClampShieldHours(hours), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShieldDecisionIP, 0)
	for rows.Next() {
		var item ShieldDecisionIP
		if err := rows.Scan(&item.IP, &item.Count, &item.Decision, &item.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
