package store

import (
	"context"
	"database/sql"
	"os"
	"testing"

	_ "github.com/go-sql-driver/mysql"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		dsn = os.Getenv("DORIAN_TEST_MYSQL_DSN")
	}
	if dsn == "" {
		t.Skip("set TEST_MYSQL_DSN or DORIAN_TEST_MYSQL_DSN to a test database")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Skipf("mysql unavailable: %v", err)
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		t.Skipf("mysql ping failed: %v", err)
	}
	return db
}

func TestSecondFreqNoOpUpdateDoesNotReturnNotFound(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	ctx := context.Background()
	var ruleID, wafRuleID int64
	var url, behavior, status string
	var requestCount, burst int
	err := db.QueryRowContext(ctx, `
		SELECT id, waf_rule_id, url, request_count, burst, behavior, COALESCE(status, '')
		FROM waf_secondfreqlimit
		ORDER BY id DESC
		LIMIT 1`).Scan(&ruleID, &wafRuleID, &url, &requestCount, &burst, &behavior, &status)
	if err == sql.ErrNoRows {
		t.Skip("no second-freq rules to test")
	}
	if err != nil {
		t.Fatalf("load rule: %v", err)
	}

	store := NewWafSecondStore(db)
	input := WafSecondInput{
		URL:          url,
		RequestCount: requestCount,
		Burst:        burst,
		Behavior:     behavior,
		Status:       status,
	}

	// First no-op update.
	if _, err := store.Update(ctx, wafRuleID, ruleID, input); err != nil {
		t.Fatalf("first no-op update: %v", err)
	}
	// Second no-op update (Protect quick-tuning often repeats identical payloads).
	if _, err := store.Update(ctx, wafRuleID, ruleID, input); err != nil {
		t.Fatalf("second no-op update: %v", err)
	}
}

func TestResponseFreqNoOpUpdateDoesNotReturnNotFound(t *testing.T) {
	db := openTestDB(t)
	defer db.Close()

	ctx := context.Background()
	var ruleID, wafRuleID int64
	var url, code, behavior, status string
	var timeSec, count int
	err := db.QueryRowContext(ctx, `
		SELECT id, waf_rule_id, url, response_code, time, response_count, behavior, COALESCE(status, '')
		FROM waf_responsefreq
		ORDER BY id DESC
		LIMIT 1`).Scan(&ruleID, &wafRuleID, &url, &code, &timeSec, &count, &behavior, &status)
	if err == sql.ErrNoRows {
		t.Skip("no response-freq rules to test")
	}
	if err != nil {
		t.Fatalf("load rule: %v", err)
	}

	store := NewWafResponseStore(db)
	input := WafResponseInput{
		URL:           url,
		ResponseCode:  code,
		TimeSeconds:   timeSec,
		ResponseCount: count,
		Behavior:      behavior,
		Status:        status,
	}
	if _, err := store.Update(ctx, wafRuleID, ruleID, input); err != nil {
		t.Fatalf("no-op update: %v", err)
	}
	if _, err := store.Update(ctx, wafRuleID, ruleID, input); err != nil {
		t.Fatalf("repeat no-op update: %v", err)
	}
}
