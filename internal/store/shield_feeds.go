package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// ShieldFeedStatus is the Bad IP lists sync health reported by an edge.
type ShieldFeedStatus struct {
	ServerID   int64          `json:"serverId"`
	OK         bool           `json:"ok"`
	TotalCIDRs int            `json:"totalCidrs"`
	UpdatedAt  *time.Time     `json:"updatedAt,omitempty"`
	Feeds      map[string]int `json:"feeds,omitempty"`
}

// ShieldFeedStore persists per-edge shield_feeds from report_edge_configure.
type ShieldFeedStore interface {
	EnsureSchema(ctx context.Context) error
	Upsert(ctx context.Context, serverID int64, status ShieldFeedStatus) error
	Get(ctx context.Context, serverID int64) (ShieldFeedStatus, error)
	ListByServers(ctx context.Context, serverIDs []int64) ([]ShieldFeedStatus, error)
}

type shieldFeedStore struct {
	db *sql.DB
}

func NewShieldFeedStore(db *sql.DB) ShieldFeedStore {
	return &shieldFeedStore{db: db}
}

func (store *shieldFeedStore) EnsureSchema(ctx context.Context) error {
	_, err := store.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS shield_feed_status (
			server_id BIGINT NOT NULL,
			ok TINYINT(1) NOT NULL DEFAULT 0,
			total_cidrs INT NOT NULL DEFAULT 0,
			updated_at DATETIME NULL,
			feeds_json JSON NULL,
			reported_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			PRIMARY KEY (server_id),
			CONSTRAINT shield_feed_status_server_fk
				FOREIGN KEY (server_id) REFERENCES servers (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`)
	return err
}

func (store *shieldFeedStore) Upsert(ctx context.Context, serverID int64, status ShieldFeedStatus) error {
	if serverID <= 0 {
		return fmt.Errorf("invalid server id")
	}
	feedsJSON, _ := json.Marshal(status.Feeds)
	if status.Feeds == nil {
		feedsJSON = []byte("{}")
	}
	var updated any
	if status.UpdatedAt != nil {
		updated = status.UpdatedAt.UTC()
	}
	_, err := store.db.ExecContext(ctx, `
		INSERT INTO shield_feed_status (server_id, ok, total_cidrs, updated_at, feeds_json)
		VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			ok = VALUES(ok),
			total_cidrs = VALUES(total_cidrs),
			updated_at = VALUES(updated_at),
			feeds_json = VALUES(feeds_json)`,
		serverID, boolToTiny(status.OK), status.TotalCIDRs, updated, string(feedsJSON))
	return err
}

func (store *shieldFeedStore) Get(ctx context.Context, serverID int64) (ShieldFeedStatus, error) {
	var item ShieldFeedStatus
	var okInt int
	var updated sql.NullTime
	var feedsRaw []byte
	err := store.db.QueryRowContext(ctx, `
		SELECT server_id, ok, total_cidrs, updated_at, feeds_json
		FROM shield_feed_status WHERE server_id = ?`, serverID).Scan(
		&item.ServerID, &okInt, &item.TotalCIDRs, &updated, &feedsRaw)
	if err == sql.ErrNoRows {
		return ShieldFeedStatus{ServerID: serverID, Feeds: map[string]int{}}, errNotFound
	}
	if err != nil {
		return ShieldFeedStatus{}, err
	}
	item.OK = okInt != 0
	if updated.Valid {
		t := updated.Time
		item.UpdatedAt = &t
	}
	_ = json.Unmarshal(feedsRaw, &item.Feeds)
	if item.Feeds == nil {
		item.Feeds = map[string]int{}
	}
	return item, nil
}

func (store *shieldFeedStore) ListByServers(ctx context.Context, serverIDs []int64) ([]ShieldFeedStatus, error) {
	out := make([]ShieldFeedStatus, 0)
	if len(serverIDs) == 0 {
		return out, nil
	}
	for _, id := range serverIDs {
		item, err := store.Get(ctx, id)
		if err != nil {
			if IsNotFound(err) {
				continue
			}
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}
