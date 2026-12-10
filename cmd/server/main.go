package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vue-project-backend/internal/acme"
	"vue-project-backend/internal/api"
	"vue-project-backend/internal/applog"
	"vue-project-backend/internal/config"
	"vue-project-backend/internal/db"
	"vue-project-backend/internal/remotesvc"
	"vue-project-backend/internal/secretbox"
	"vue-project-backend/internal/store"
	"vue-project-backend/internal/worker"
)

func main() {
	applog.Install("api")
	cfg := config.Load()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	connection, err := db.Open(cfg)
	if err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "database", "error": err.Error()})
		os.Exit(1)
	}
	defer func() {
		if closeErr := connection.Close(); closeErr != nil {
			applog.Warnf("api", "shutdown_warning", map[string]any{"step": "database_close", "error": closeErr.Error()})
		}
	}()

	go db.WatchPool(ctx, connection, time.Minute, log.Printf)

	redisClient, err := db.OpenRedis(cfg)
	if err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "redis", "error": err.Error()})
		os.Exit(1)
	}
	defer func() {
		if closeErr := redisClient.Close(); closeErr != nil {
			applog.Warnf("api", "shutdown_warning", map[string]any{"step": "redis_close", "error": closeErr.Error()})
		}
	}()

	encryptionKey, err := secretbox.ParseKey(cfg.DataEncryptionKey)
	if err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "data_encryption_key", "error": "DATA_ENCRYPTION_KEY is missing or invalid (32 bytes, base64 or hex; generate with `openssl rand -base64 32`): " + err.Error()})
		os.Exit(1)
	}
	secrets, err := secretbox.New(encryptionKey)
	if err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "data_encryption_key", "error": err.Error()})
		os.Exit(1)
	}

	userStore := store.NewUserStore(connection)
	if migrated, err := userStore.MigrateLegacyPasswords(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "password_migration", "migrated": migrated, "error": err.Error()})
		os.Exit(1)
	} else if migrated > 0 {
		applog.Infof("api", "password_migration", map[string]any{"hashed": migrated})
	}
	l4Store := store.NewL4Store(connection)
	// Non-fatal: if the DB user may not drop triggers, new edges keep getting an
	// L4 config row from the old trigger, which is harmless.
	if err := l4Store.EnsureSchema(ctx); err != nil {
		applog.Warnf("api", "l4_trigger_drop_failed", map[string]any{"error": err.Error(), "effect": "new edges still get an L4 config row"})
	}
	l4WhitelistStore := store.NewL4WhitelistStore(connection)
	l4BlacklistStore := store.NewL4BlacklistStore(connection)
	serverStore := store.NewServerStore(connection, secrets)
	if sealed, err := serverStore.EncryptLegacySecrets(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "ssh_password_encryption", "encrypted": sealed, "error": err.Error()})
		os.Exit(1)
	} else if sealed > 0 {
		applog.Infof("api", "ssh_password_encryption", map[string]any{"encrypted": sealed})
	}
	sshKnownHostStore := store.NewSSHKnownHostStore(connection)
	remotesvc.SetKnownHostStore(sshKnownHostStore)
	l4LiveAttackStore := store.NewL4LiveAttackStore(connection)
	l4AttackStatsStore := store.NewL4AttackStatsStore(connection)
	l7BlockEventStore := store.NewL7BlockEventStore(connection)
	securityEventStore := store.NewSecurityEventStore(connection)
	serverTrafficStatsStore := store.NewServerTrafficStatsStore(connection)
	wafWhitelistStore := store.NewWafWhitelistStore(connection)
	wafBlacklistStore := store.NewWafBlacklistStore(connection)
	wafGeoStore := store.NewWafGeoStore(connection)
	wafAntiCcStore := store.NewWafAntiCcStore(connection)
	wafAntiHeaderStore := store.NewWafAntiHeaderStore(connection)
	wafIntervalStore := store.NewWafIntervalStore(connection)
	wafSecondStore := store.NewWafSecondStore(connection)
	wafResponseStore := store.NewWafResponseStore(connection)
	wafUserAgentStore := store.NewWafUserAgentStore(connection)
	upstreamStore := store.NewUpstreamServerStore(connection)
	listeningPortStore := store.NewListeningPortStore(connection)
	cacheRuleStore := store.NewCacheRuleStore(connection)
	compressStore := store.NewCompressStore(connection)
	blacklistStore := store.NewBlacklistStore(redisClient)
	siteStore := store.NewSiteStore(connection, secrets)
	if sealed, err := siteStore.EncryptLegacySecrets(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "tls_key_encryption", "encrypted": sealed, "error": err.Error()})
		os.Exit(1)
	} else if sealed > 0 {
		applog.Infof("api", "tls_key_encryption", map[string]any{"encrypted": sealed})
	}
	wafRuleStore := store.NewWafRuleStore(connection)
	if err := store.EnsureProtectionProfiles(ctx, connection); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "protection_profiles", "error": err.Error()})
		os.Exit(1)
	}
	siteListeningPortStore := store.NewSiteListeningPortStore(connection)
	originRouteStore := store.NewSiteOriginRouteStore(connection)
	if err := originRouteStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "site_origin_routes_schema", "error": err.Error()})
		os.Exit(1)
	}
	l7GuardStore := store.NewL7GuardStore(connection)
	if err := l7GuardStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "l7_guard_settings_schema", "error": err.Error()})
		os.Exit(1)
	}
	shieldSettingsStore := store.NewShieldSettingsStore(connection)
	if err := shieldSettingsStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "shield_settings_schema", "error": err.Error()})
		os.Exit(1)
	}
	shieldUserBlockStore := store.NewShieldUserBlockStore(connection)
	if err := shieldUserBlockStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "shield_user_blocks_schema", "error": err.Error()})
		os.Exit(1)
	}
	shieldSharingStore := store.NewShieldSharingStore(connection)
	if err := shieldSharingStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "shield_sharing_schema", "error": err.Error()})
		os.Exit(1)
	}
	shieldFilterStore := store.NewShieldRequestFilterStore(connection)
	if err := shieldFilterStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "shield_request_filters_schema", "error": err.Error()})
		os.Exit(1)
	}
	shieldDecisionStore := store.NewShieldDecisionStore(connection)
	if err := shieldDecisionStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "shield_decisions_schema", "error": err.Error()})
		os.Exit(1)
	}
	shieldCLIStore := store.NewShieldCLIStore(connection)
	if err := shieldCLIStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "shield_cli_schema", "error": err.Error()})
		os.Exit(1)
	}
	shieldFeedStore := store.NewShieldFeedStore(connection)
	if err := shieldFeedStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "shield_feed_status_schema", "error": err.Error()})
		os.Exit(1)
	}
	if err := securityEventStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "security_events_schema", "error": err.Error()})
		os.Exit(1)
	}
	l7AttackStore := store.NewL7AttackStore(connection)
	if err := l7AttackStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "l7_attacks_schema", "error": err.Error()})
		os.Exit(1)
	}
	hostMetricsSampleStore := store.NewHostMetricsSampleStore(connection)
	if err := hostMetricsSampleStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "host_metrics_samples_schema", "error": err.Error()})
		os.Exit(1)
	}
	auditLogStore := store.NewAuditLogStore(connection)
	apiTokenStore := store.NewAPITokenStore(connection)
	licensePlanStore := store.NewLicensePlanStore(connection)
	orderStore := store.NewOrderStore(connection, secrets)
	if err := orderStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "orders_schema", "error": err.Error()})
		os.Exit(1)
	}
	notificationStore := store.NewNotificationStore(connection)
	if err := notificationStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "panel_notifications_schema", "error": err.Error()})
		os.Exit(1)
	}
	webhookStore := store.NewWebhookStore(connection, secrets)
	if err := webhookStore.EnsureSchema(ctx); err != nil {
		applog.Errorf("api", "startup_failed", map[string]any{"step": "webhooks_schema", "error": err.Error()})
		os.Exit(1)
	}
	api.ConfigureWebhooks(ctx, webhookStore, connection)
	authSessionStore := store.NewAuthSessionStore(connection)
	panelSettingsStore := store.NewPanelSettingsStore(connection)
	userTokenStore := store.NewUserTokenStore(connection)
	for step, ensure := range map[string]func(context.Context) error{
		"user_sessions_schema":  authSessionStore.EnsureSchema,
		"panel_settings_schema": panelSettingsStore.EnsureSchema,
		"user_tokens_schema":    userTokenStore.EnsureSchema,
	} {
		if err := ensure(ctx); err != nil {
			applog.Errorf("api", "startup_failed", map[string]any{"step": step, "error": err.Error()})
			os.Exit(1)
		}
	}
	mfaStore := store.NewMFAStore(connection)
	loginThrottleStore := store.NewLoginThrottleStore(redisClient, store.LoginThrottleConfig{
		MaxAccountFailures: cfg.LoginMaxAccountFailures,
		MaxIPFailures:      cfg.LoginMaxIPFailures,
		Window:             time.Duration(cfg.LoginFailureWindowMinutes) * time.Minute,
		Lockout:            time.Duration(cfg.LoginLockoutMinutes) * time.Minute,
	})
	certIssuer := acme.NewIssuer(cfg, siteStore)
	handler := api.NewRouter(ctx, cfg, userStore, mfaStore, loginThrottleStore, serverStore, l4Store, l4WhitelistStore, l4BlacklistStore, l4LiveAttackStore, l4AttackStatsStore, l7BlockEventStore, securityEventStore, serverTrafficStatsStore, wafWhitelistStore, wafBlacklistStore, wafGeoStore, wafAntiCcStore, wafAntiHeaderStore, wafIntervalStore, wafSecondStore, wafResponseStore, wafUserAgentStore, upstreamStore, listeningPortStore, cacheRuleStore, compressStore, blacklistStore, siteStore, wafRuleStore, siteListeningPortStore, originRouteStore, l7GuardStore, l7AttackStore, hostMetricsSampleStore, shieldSettingsStore, shieldUserBlockStore, shieldSharingStore, shieldFilterStore, shieldDecisionStore, shieldCLIStore, shieldFeedStore, auditLogStore, apiTokenStore, licensePlanStore, notificationStore, authSessionStore, panelSettingsStore, userTokenStore, orderStore, certIssuer, connection)

	// Closed Sparta/Athens buckets are pushed by Angelos via report_edge_metrics.
	// Keep the Athens :9000 scrape worker available only when explicitly enabled.
	if cfg.MetricsScrapeEnabled {
		worker.StartIPRequestStatsCollector(ctx, cfg, connection, serverStore)
	}
	worker.StartHostMetricsSampler(ctx, serverStore, hostMetricsSampleStore)
	certIssuer.Start(ctx)

	server := &http.Server{
		Addr:    net.JoinHostPort(cfg.Host, cfg.Port),
		Handler: handler,
		// Do not set ReadTimeout/WriteTimeout globally: they break long-lived
		// WebSocket streams (access log tail). Per-request limits use ReadHeaderTimeout.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		applog.Infof("api", "listening", map[string]any{"addr": server.Addr})
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			applog.Errorf("api", "server_error", map[string]any{"error": err.Error()})
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	// Cancel background workers.
	cancel()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		applog.Warnf("api", "shutdown_failed", map[string]any{"error": err.Error()})
	} else {
		applog.Infof("api", "shutdown_ok", nil)
	}
}
