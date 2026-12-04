package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

const securityEventIDMaxLen = 191

// SecurityEventID is the idempotency key of an edge report. It mirrors
// build_event_id in Angelos core/report_spool.py so events from edges that do
// not send event_id yet, the archive backfill, and spooled retries all collide:
//
//	<req_id>:<command>:<data>
//	<req_id>:report_block_ip:<ip>:<unix>
//	<req_id|->:<command>:<data>:<unix>   (report_license, or no req_id)
func SecurityEventID(report SecurityEventReport, occurredAt time.Time) string {
	command := strings.ToLower(strings.TrimSpace(report.Command))
	reqID := strings.TrimSpace(report.ReqID)
	if reqID == "" {
		reqID = "-"
	}
	stamp := strconv.FormatInt(occurredAt.Unix(), 10)
	if command == "report_block_ip" {
		ip := strings.TrimSpace(report.SourceIP)
		if ip == "" {
			ip = "-"
		}
		return reqID + ":report_block_ip:" + ip + ":" + stamp
	}
	data := strings.TrimSpace(report.Data)
	if command == "report_license" || reqID == "-" {
		return reqID + ":" + command + ":" + data + ":" + stamp
	}
	return reqID + ":" + command + ":" + data
}

func normalizeSecurityEventID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) <= securityEventIDMaxLen {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// EnsureSchema adds the event_id idempotency key. Existing lifecycle rows get
// the key on their oldest row so retries of already stored events are dropped.
func (store *securityEventStore) EnsureSchema(ctx context.Context) error {
	var columns int
	if err := store.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_events' AND COLUMN_NAME = 'event_id'`).Scan(&columns); err != nil {
		return err
	}
	if columns == 0 {
		if _, err := store.db.ExecContext(ctx, `ALTER TABLE security_events ADD COLUMN event_id VARCHAR(191) NULL DEFAULT NULL AFTER req_id`); err != nil {
			return err
		}
		if _, err := store.db.ExecContext(ctx, `
			UPDATE security_events s
			JOIN (
				SELECT MIN(id) AS id FROM security_events
				WHERE req_id <> '' AND command IN ('report_attack', 'report_protection', 'report_l7_attack')
				GROUP BY server_id, req_id, command, event_data
			) first_row ON first_row.id = s.id
			SET s.event_id = LEFT(CONCAT(s.req_id, ':', LOWER(s.command), ':', s.event_data), 191)`); err != nil {
			return err
		}
	}
	var indexes int
	if err := store.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM information_schema.STATISTICS
		WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'security_events' AND INDEX_NAME = 'uq_security_events_event'`).Scan(&indexes); err != nil {
		return err
	}
	if indexes == 0 {
		if _, err := store.db.ExecContext(ctx, `ALTER TABLE security_events ADD UNIQUE KEY uq_security_events_event (server_id, event_id)`); err != nil {
			return err
		}
	}
	return nil
}

func isDuplicateKey(err error) bool {
	var mysqlErr *mysql.MySQLError
	return errors.As(err, &mysqlErr) && mysqlErr.Number == 1062
}
