package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

const (
	ShieldShareKindAlert     = "alert"
	ShieldShareKindClose     = "close"
	ShieldShareKindReopen    = "reopen"
	ShieldShareKindPermanent = "permanent"

	ShieldClosedStatusClosed    = "closed"
	ShieldClosedStatusPermanent = "permanent"
	ShieldClosedStatusOpen      = "open"
)

// ShieldSharingEvent is one sharing detection report (from edge or panel seed).
type ShieldSharingEvent struct {
	ID             int64     `json:"id"`
	SiteID         int64     `json:"siteId"`
	ServerID       int64     `json:"serverId,omitempty"`
	Username       string    `json:"username"`
	Kind           string    `json:"kind"`
	IPCount        int       `json:"ipCount"`
	ProviderCount  int       `json:"providerCount"`
	IPs            []string  `json:"ips,omitempty"`
	Providers      []string  `json:"providers,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

// ShieldSharingEventInput is the ingest / create payload.
type ShieldSharingEventInput struct {
	SiteID        int64    `json:"siteId"`
	Username      string   `json:"username"`
	Kind          string   `json:"kind"`
	IPCount       int      `json:"ipCount"`
	ProviderCount int      `json:"providerCount"`
	IPs           []string `json:"ips"`
	Providers     []string `json:"providers"`
	Detail        string   `json:"detail"`
}

// ShieldClosedUser tracks an account closed for sharing.
type ShieldClosedUser struct {
	ID          int64      `json:"id"`
	SiteID      int64      `json:"siteId"`
	Username    string     `json:"username"`
	Status      string     `json:"status"`
	CloseCount  int        `json:"closeCount"`
	ReopenCount int        `json:"reopenCount"`
	LastReason  string     `json:"lastReason,omitempty"`
	ClosedAt    *time.Time `json:"closedAt,omitempty"`
	OpensAt     *time.Time `json:"opensAt,omitempty"`
	UpdatedAt   time.Time  `json:"updatedAt"`
}

// ShieldMacScanEvent records a MAG/Stalker MAC flood ban.
type ShieldMacScanEvent struct {
	ID        int64     `json:"id"`
	SiteID    int64     `json:"siteId"`
	ServerID  int64     `json:"serverId,omitempty"`
	IP        string    `json:"ip"`
	MACCount  int       `json:"macCount"`
	Detail    string    `json:"detail,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// ShieldMacScanInput is the ingest payload.
type ShieldMacScanInput struct {
	SiteID   int64  `json:"siteId"`
	IP       string `json:"ip"`
	MACCount int    `json:"macCount"`
	Detail   string `json:"detail"`
}

// ShieldSharingStore persists sharing events, closed users, and MAC scan events.
type ShieldSharingStore interface {
	EnsureSchema(ctx context.Context) error
	ListEvents(ctx context.Context, siteID int64, hours, limit int) ([]ShieldSharingEvent, error)
	CreateEvent(ctx context.Context, serverID int64, input ShieldSharingEventInput) (ShieldSharingEvent, error)
	ListClosed(ctx context.Context, siteID int64) ([]ShieldClosedUser, error)
	Reopen(ctx context.Context, siteID, id int64, maxReopen int) (ShieldClosedUser, error)
	ListMacScans(ctx context.Context, siteID int64, hours, limit int) ([]ShieldMacScanEvent, error)
	CreateMacScan(ctx context.Context, serverID int64, input ShieldMacScanInput) (ShieldMacScanEvent, error)
}

type shieldSharingStore struct {
	db *sql.DB
}

func NewShieldSharingStore(db *sql.DB) ShieldSharingStore {
	return &shieldSharingStore{db: db}
}

func (store *shieldSharingStore) EnsureSchema(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS shield_sharing_events (
			id BIGINT NOT NULL AUTO_INCREMENT,
			site_id BIGINT NOT NULL,
			server_id BIGINT NOT NULL DEFAULT 0,
			username VARCHAR(255) NOT NULL,
			kind VARCHAR(32) NOT NULL,
			ip_count INT NOT NULL DEFAULT 0,
			provider_count INT NOT NULL DEFAULT 0,
			ips_json JSON NULL,
			providers_json JSON NULL,
			detail VARCHAR(512) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			KEY shield_sharing_events_site_created (site_id, created_at),
			CONSTRAINT shield_sharing_events_site_fk
				FOREIGN KEY (site_id) REFERENCES sites (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS shield_closed_users (
			id BIGINT NOT NULL AUTO_INCREMENT,
			site_id BIGINT NOT NULL,
			username VARCHAR(255) NOT NULL,
			status VARCHAR(32) NOT NULL,
			close_count INT NOT NULL DEFAULT 0,
			reopen_count INT NOT NULL DEFAULT 0,
			last_reason VARCHAR(512) NOT NULL DEFAULT '',
			closed_at DATETIME NULL,
			opens_at DATETIME NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			UNIQUE KEY shield_closed_users_site_user (site_id, username),
			CONSTRAINT shield_closed_users_site_fk
				FOREIGN KEY (site_id) REFERENCES sites (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS shield_mac_scan_events (
			id BIGINT NOT NULL AUTO_INCREMENT,
			site_id BIGINT NOT NULL,
			server_id BIGINT NOT NULL DEFAULT 0,
			ip VARCHAR(64) NOT NULL,
			mac_count INT NOT NULL DEFAULT 0,
			detail VARCHAR(512) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (id),
			KEY shield_mac_scan_site_created (site_id, created_at),
			CONSTRAINT shield_mac_scan_events_site_fk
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

func (store *shieldSharingStore) ListEvents(ctx context.Context, siteID int64, hours, limit int) ([]ShieldSharingEvent, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, site_id, server_id, username, kind, ip_count, provider_count,
		       ips_json, providers_json, detail, created_at
		FROM shield_sharing_events
		WHERE site_id = ?`+windowClause(hours)+`
		ORDER BY created_at DESC, id DESC
		LIMIT ?`, windowArgs(siteID, hours, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShieldSharingEvent, 0)
	for rows.Next() {
		item, err := scanSharingEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *shieldSharingStore) CreateEvent(ctx context.Context, serverID int64, input ShieldSharingEventInput) (ShieldSharingEvent, error) {
	username := strings.TrimSpace(input.Username)
	kind := normalizeShareKind(input.Kind)
	if input.SiteID <= 0 || username == "" {
		return ShieldSharingEvent{}, fmt.Errorf("site id and username are required")
	}
	ipsJSON, _ := json.Marshal(normalizeStringList(input.IPs))
	providersJSON, _ := json.Marshal(normalizeStringList(input.Providers))
	ipCount := input.IPCount
	if ipCount <= 0 {
		ipCount = len(input.IPs)
	}
	providerCount := input.ProviderCount
	if providerCount <= 0 {
		providerCount = len(input.Providers)
	}

	res, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_sharing_events
			(site_id, server_id, username, kind, ip_count, provider_count, ips_json, providers_json, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		input.SiteID, serverID, username, kind, ipCount, providerCount,
		string(ipsJSON), string(providersJSON), strings.TrimSpace(input.Detail))
	if err != nil {
		return ShieldSharingEvent{}, err
	}
	id, _ := res.LastInsertId()

	if kind == ShieldShareKindClose || kind == ShieldShareKindPermanent {
		if err := store.upsertClosedFromEvent(ctx, input.SiteID, username, kind, strings.TrimSpace(input.Detail)); err != nil {
			return ShieldSharingEvent{}, err
		}
	}

	row := store.db.QueryRowContext(ctx, `
		SELECT id, site_id, server_id, username, kind, ip_count, provider_count,
		       ips_json, providers_json, detail, created_at
		FROM shield_sharing_events WHERE id = ?`, id)
	return scanSharingEvent(row)
}

func (store *shieldSharingStore) upsertClosedFromEvent(ctx context.Context, siteID int64, username, kind, reason string) error {
	status := ShieldClosedStatusClosed
	if kind == ShieldShareKindPermanent {
		status = ShieldClosedStatusPermanent
	}
	now := time.Now().UTC()
	opensAt := now.Add(24 * time.Hour)
	_, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_closed_users
			(site_id, username, status, close_count, reopen_count, last_reason, closed_at, opens_at)
		VALUES (?, ?, ?, 1, 0, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			status = VALUES(status),
			close_count = close_count + 1,
			last_reason = VALUES(last_reason),
			closed_at = VALUES(closed_at),
			opens_at = IF(VALUES(status) = 'permanent', NULL, VALUES(opens_at))`,
		siteID, username, status, reason, now, opensAt)
	return err
}

func (store *shieldSharingStore) ListClosed(ctx context.Context, siteID int64) ([]ShieldClosedUser, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, site_id, username, status, close_count, reopen_count, last_reason, closed_at, opens_at, updated_at
		FROM shield_closed_users
		WHERE site_id = ?
		ORDER BY updated_at DESC, id DESC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShieldClosedUser, 0)
	for rows.Next() {
		item, err := scanClosedUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *shieldSharingStore) Reopen(ctx context.Context, siteID, id int64, maxReopen int) (ShieldClosedUser, error) {
	if siteID <= 0 || id <= 0 {
		return ShieldClosedUser{}, fmt.Errorf("invalid id")
	}
	if maxReopen < 0 {
		maxReopen = 2
	}
	var current ShieldClosedUser
	row := store.db.QueryRowContext(ctx, `
		SELECT id, site_id, username, status, close_count, reopen_count, last_reason, closed_at, opens_at, updated_at
		FROM shield_closed_users WHERE site_id = ? AND id = ?`, siteID, id)
	current, err := scanClosedUser(row)
	if err != nil {
		return ShieldClosedUser{}, err
	}
	if current.Status == ShieldClosedStatusPermanent {
		return ShieldClosedUser{}, fmt.Errorf("user is permanently closed; create a new username")
	}
	if current.Status == ShieldClosedStatusOpen {
		return current, nil
	}
	if current.ReopenCount >= maxReopen {
		_, err := store.db.ExecContext(ctx, `
			UPDATE shield_closed_users
			SET status = ?, opens_at = NULL, last_reason = ?
			WHERE site_id = ? AND id = ?`,
			ShieldClosedStatusPermanent, "max reopen reached", siteID, id)
		if err != nil {
			return ShieldClosedUser{}, err
		}
		return store.getClosed(ctx, siteID, id)
	}

	_, err = store.db.ExecContext(ctx, `
		UPDATE shield_closed_users
		SET status = ?, reopen_count = reopen_count + 1, opens_at = NULL, last_reason = ?
		WHERE site_id = ? AND id = ?`,
		ShieldClosedStatusOpen, "reopened from panel", siteID, id)
	if err != nil {
		return ShieldClosedUser{}, err
	}

	_, _ = store.db.ExecContext(ctx, `
		INSERT INTO shield_sharing_events
			(site_id, server_id, username, kind, ip_count, provider_count, detail)
		VALUES (?, 0, ?, ?, 0, 0, ?)`,
		siteID, current.Username, ShieldShareKindReopen, "reopened from panel")

	return store.getClosed(ctx, siteID, id)
}

func (store *shieldSharingStore) getClosed(ctx context.Context, siteID, id int64) (ShieldClosedUser, error) {
	row := store.db.QueryRowContext(ctx, `
		SELECT id, site_id, username, status, close_count, reopen_count, last_reason, closed_at, opens_at, updated_at
		FROM shield_closed_users WHERE site_id = ? AND id = ?`, siteID, id)
	return scanClosedUser(row)
}

func (store *shieldSharingStore) ListMacScans(ctx context.Context, siteID int64, hours, limit int) ([]ShieldMacScanEvent, error) {
	if siteID <= 0 {
		return nil, fmt.Errorf("invalid site id")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT id, site_id, server_id, ip, mac_count, detail, created_at
		FROM shield_mac_scan_events
		WHERE site_id = ?`+windowClause(hours)+`
		ORDER BY created_at DESC, id DESC
		LIMIT ?`, windowArgs(siteID, hours, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ShieldMacScanEvent, 0)
	for rows.Next() {
		var item ShieldMacScanEvent
		if err := rows.Scan(&item.ID, &item.SiteID, &item.ServerID, &item.IP, &item.MACCount, &item.Detail, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (store *shieldSharingStore) CreateMacScan(ctx context.Context, serverID int64, input ShieldMacScanInput) (ShieldMacScanEvent, error) {
	ip := strings.TrimSpace(input.IP)
	if input.SiteID <= 0 || ip == "" {
		return ShieldMacScanEvent{}, fmt.Errorf("site id and ip are required")
	}
	macCount := input.MACCount
	if macCount < 1 {
		macCount = 1
	}
	res, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_mac_scan_events (site_id, server_id, ip, mac_count, detail)
		VALUES (?, ?, ?, ?, ?)`,
		input.SiteID, serverID, ip, macCount, strings.TrimSpace(input.Detail))
	if err != nil {
		return ShieldMacScanEvent{}, err
	}
	id, _ := res.LastInsertId()
	var item ShieldMacScanEvent
	err = store.db.QueryRowContext(ctx, `
		SELECT id, site_id, server_id, ip, mac_count, detail, created_at
		FROM shield_mac_scan_events WHERE id = ?`, id).Scan(
		&item.ID, &item.SiteID, &item.ServerID, &item.IP, &item.MACCount, &item.Detail, &item.CreatedAt)
	return item, err
}

type shieldRowScanner interface {
	Scan(dest ...any) error
}

func scanSharingEvent(row shieldRowScanner) (ShieldSharingEvent, error) {
	var item ShieldSharingEvent
	var ipsRaw, providersRaw []byte
	if err := row.Scan(
		&item.ID, &item.SiteID, &item.ServerID, &item.Username, &item.Kind,
		&item.IPCount, &item.ProviderCount, &ipsRaw, &providersRaw, &item.Detail, &item.CreatedAt,
	); err != nil {
		if err == sql.ErrNoRows {
			return ShieldSharingEvent{}, errNotFound
		}
		return ShieldSharingEvent{}, err
	}
	_ = json.Unmarshal(ipsRaw, &item.IPs)
	_ = json.Unmarshal(providersRaw, &item.Providers)
	if item.IPs == nil {
		item.IPs = []string{}
	}
	if item.Providers == nil {
		item.Providers = []string{}
	}
	return item, nil
}

func scanClosedUser(row shieldRowScanner) (ShieldClosedUser, error) {
	var item ShieldClosedUser
	var closedAt, opensAt sql.NullTime
	if err := row.Scan(
		&item.ID, &item.SiteID, &item.Username, &item.Status,
		&item.CloseCount, &item.ReopenCount, &item.LastReason,
		&closedAt, &opensAt, &item.UpdatedAt,
	); err != nil {
		if err == sql.ErrNoRows {
			return ShieldClosedUser{}, errNotFound
		}
		return ShieldClosedUser{}, err
	}
	if closedAt.Valid {
		t := closedAt.Time
		item.ClosedAt = &t
	}
	if opensAt.Valid {
		t := opensAt.Time
		item.OpensAt = &t
	}
	return item, nil
}

func normalizeShareKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case ShieldShareKindClose:
		return ShieldShareKindClose
	case ShieldShareKindReopen:
		return ShieldShareKindReopen
	case ShieldShareKindPermanent:
		return ShieldShareKindPermanent
	default:
		return ShieldShareKindAlert
	}
}

func normalizeStringList(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// windowClause limits rows to the last `hours` (0 = no window).
func windowClause(hours int) string {
	if hours <= 0 {
		return ""
	}
	return " AND created_at >= (NOW() - INTERVAL ? HOUR)"
}

func windowArgs(siteID int64, hours, limit int) []any {
	if hours <= 0 {
		return []any{siteID, limit}
	}
	return []any{siteID, ClampShieldHours(hours), limit}
}
