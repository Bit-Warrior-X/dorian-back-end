package api

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"vue-project-backend/internal/store"
)

func TestInstallEdgeSiteLicenseV2AgainstLiveEdge20(t *testing.T) {
	if os.Getenv("RUN_LIVE_EDGE_LICENSE_TEST") != "1" {
		t.Skip("set RUN_LIVE_EDGE_LICENSE_TEST=1 to hit live edge-20")
	}
	panelDeployLicenseBaseURL = "http://127.0.0.1:9090"
	dsn := os.Getenv("LIVE_EDGE_TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("set LIVE_EDGE_TEST_MYSQL_DSN to the panel database")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var server store.ServerView
	err = db.QueryRow(`SELECT id, name, ip, token FROM servers WHERE id = 1034`).Scan(
		&server.ID, &server.Name, &server.IP, &server.Token,
	)
	if err != nil {
		t.Fatalf("load server: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := installEdgeSiteLicense(ctx, server, 1, store.LicenseKindSiteOwn, store.LicenseStatusActive, time.Now().Add(30*24*time.Hour), ""); err != nil {
		t.Fatalf("installEdgeSiteLicense: %v", err)
	}
}
