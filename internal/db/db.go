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
		dsn = fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?parseTime=true&clientFoundRows=true",
			cfg.DBUser,
			cfg.DBPassword,
			cfg.DBHost,
			cfg.DBPort,
			cfg.DBName,
		)
	} else if !strings.Contains(dsn, "clientFoundRows=") {
		// Keep no-op UPDATE RowsAffected accurate for WAF/Protect quick tuning.
		if strings.Contains(dsn, "?") {
			dsn += "&clientFoundRows=true"
		} else {
			dsn += "?clientFoundRows=true"
		}
	}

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
