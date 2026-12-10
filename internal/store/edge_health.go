package store

import (
	"context"
	"database/sql"
	"time"
)

// Edge health states.
const (
	EdgeHealthOnline  = "online"
	EdgeHealthOffline = "offline"
)

// EdgeHealth is when an edge last reported to the panel and whether the panel
// considers it online.
type EdgeHealth struct {
	ServerID   int64
	ServerName string
	LastSeen   time.Time
	State      string
	StateSince time.Time
}

type EdgeHealthStore interface {
	EnsureSchema(ctx context.Context) error
	// Touch records a report from the edge at `at`.
	Touch(ctx context.Context, serverID int64, at time.Time) error
	// List returns every edge that has reported at least once, with its name.
	List(ctx context.Context) ([]EdgeHealth, error)
	SetState(ctx context.Context, serverID int64, state string, since time.Time) error
}

type edgeHealthStore struct {
	db *sql.DB
}

func NewEdgeHealthStore(db *sql.DB) EdgeHealthStore {
	return &edgeHealthStore{db: db}
}

func (s *edgeHealthStore) EnsureSchema(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS edge_health (
			server_id BIGINT(20) NOT NULL,
			last_seen DATETIME NOT NULL,
			state VARCHAR(16) NOT NULL DEFAULT 'online',
			state_since DATETIME NOT NULL,
			PRIMARY KEY (server_id),
			CONSTRAINT fk_edge_health_server FOREIGN KEY (server_id) REFERENCES servers (id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`)
	return err
}

func (s *edgeHealthStore) Touch(ctx context.Context, serverID int64, at time.Time) error {
	at = at.UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO edge_health (server_id, last_seen, state, state_since) VALUES (?, ?, 'online', ?)
		ON DUPLICATE KEY UPDATE last_seen = GREATEST(last_seen, VALUES(last_seen))`,
		serverID, at, at)
	return err
}

func (s *edgeHealthStore) List(ctx context.Context) ([]EdgeHealth, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT h.server_id, COALESCE(sv.name, ''), h.last_seen, h.state, h.state_since
		FROM edge_health h JOIN servers sv ON sv.id = h.server_id
		ORDER BY h.server_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EdgeHealth
	for rows.Next() {
		var h EdgeHealth
		if err := rows.Scan(&h.ServerID, &h.ServerName, &h.LastSeen, &h.State, &h.StateSince); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *edgeHealthStore) SetState(ctx context.Context, serverID int64, state string, since time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE edge_health SET state = ?, state_since = ? WHERE server_id = ?`,
		state, since.UTC(), serverID)
	return err
}
