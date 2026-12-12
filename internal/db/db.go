package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"vue-project-backend/internal/config"
)

func Open(cfg config.Config) (*sql.DB, error) {
	dsn := cfg.DSN
	if dsn == "" {
		dsn = fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?parseTime=true",
			cfg.DBUser,
			cfg.DBPassword,
			cfg.DBHost,
			cfg.DBPort,
			cfg.DBName,
		)
	}
	dsn = withDSNDefaults(dsn)

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}

	// Overview fans out several dashboard queries at once; keep enough headroom
	// so a slow analytics scan does not stall the rest of the page.
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(16)
	db.SetConnMaxLifetime(30 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}

	return db, nil
}

// WatchPool logs connection-pool pressure once per interval, and only when
// requests had to wait for a free connection in that interval. A handler whose
// SQL is fast but whose response is slow is usually waiting here.
func WatchPool(ctx context.Context, db *sql.DB, every time.Duration, logf func(string, ...any)) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	prev := db.Stats()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		cur := db.Stats()
		if waits := cur.WaitCount - prev.WaitCount; waits > 0 {
			logf("[db] pool: %d waits for a connection in %s (waited %s in total); open=%d in_use=%d idle=%d max=%d",
				waits, every, (cur.WaitDuration - prev.WaitDuration).Round(time.Millisecond),
				cur.OpenConnections, cur.InUse, cur.Idle, cur.MaxOpenConnections)
		}
		prev = cur
	}
}

// withDSNDefaults adds driver options the panel relies on, unless the DSN
// already sets them.
//
//   - clientFoundRows: keeps no-op UPDATE RowsAffected accurate for WAF/Protect
//     quick tuning.
//   - timeTruncate=1s: handlers pass time.Now()-based bounds with microseconds.
//     MariaDB 10.11 compares such a parameter against a plain DATETIME column
//     far more slowly than a whole-second one, even though EXPLAIN shows the
//     same range plan: the 1h status-codes series took ~740 ms with microsecond
//     bounds and ~1 ms with whole seconds. Every stats table uses whole-second
//     (mostly whole-minute) buckets, so truncating loses nothing there; the
//     only sub-second columns (api_tokens, DATETIME(6)) shift by under a second.
func withDSNDefaults(dsn string) string {
	for _, opt := range []string{"clientFoundRows=true", "timeTruncate=1s"} {
		key := opt[:strings.IndexByte(opt, '=')+1]
		if strings.Contains(dsn, key) {
			continue
		}
		if strings.Contains(dsn, "?") {
			dsn += "&" + opt
		} else {
			dsn += "?" + opt
		}
	}
	return dsn
}
