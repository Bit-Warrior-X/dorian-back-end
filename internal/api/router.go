package api

import (
	"context"
	"database/sql"
	"net/http"
	"strings"

	"vue-project-backend/internal/acme"
	"vue-project-backend/internal/config"
	"vue-project-backend/internal/store"
)

func NewRouter(
	ctx context.Context,
	cfg config.Config,
	users store.UserStore,
	mfa store.MFAStore,
	loginThrottle store.LoginThrottleStore,
	servers store.ServerStore,
	l4 store.L4Store,
	l4Whitelist store.L4WhitelistStore,
	l4Blacklist store.L4BlacklistStore,
	l4LiveAttack store.L4LiveAttackStore,
	l4AttackStats store.L4AttackStatsStore,
	l7BlockEvents store.L7BlockEventStore,
	securityEvents store.SecurityEventStore,
	serverTrafficStats store.ServerTrafficStatsStore,
	wafWhitelist store.WafWhitelistStore,
	wafBlacklist store.WafBlacklistStore,
	wafGeo store.WafGeoStore,
	wafAntiCc store.WafAntiCcStore,
	wafAntiHeader store.WafAntiHeaderStore,
	wafInterval store.WafIntervalStore,
	wafSecond store.WafSecondStore,
	wafResponse store.WafResponseStore,
	wafUserAgent store.WafUserAgentStore,
	upstreamServers store.UpstreamServerStore,
	listeningPorts store.ListeningPortStore,
	cacheRules store.CacheRuleStore,
	compressSettings store.CompressStore,
	blacklist store.BlacklistStore,
	sites store.SiteStore,
	wafRules store.WafRuleStore,
	siteListeningPorts store.SiteListeningPortStore,
	originRoutes store.SiteOriginRouteStore,
	l7Guard store.L7GuardStore,
	l7Attacks store.L7AttackStore,
	hostSamples store.HostMetricsSampleStore,
	shieldSettings store.ShieldSettingsStore,
	shieldUserBlocks store.ShieldUserBlockStore,
	shieldSharing store.ShieldSharingStore,
	shieldFilters store.ShieldRequestFilterStore,
	shieldDecisions store.ShieldDecisionStore,
	shieldCLI store.ShieldCLIStore,
	shieldFeeds store.ShieldFeedStore,
	auditLogs store.AuditLogStore,
	apiTokens store.APITokenStore,
	licensePlans store.LicensePlanStore,
	notifications store.NotificationStore,
	sessions store.AuthSessionStore,
	panelSettings store.PanelSettingsStore,
	userTokens store.UserTokenStore,
	orders store.OrderStore,
	certIssuer *acme.Issuer,
	dbConn *sql.DB,
) http.Handler {
	mux := http.NewServeMux()
	servers = withEdgeSeen(servers)
	startEdgeHealth(ctx, dbConn, notifications)

	agentClient := NewAgentClient(cfg)
	configureL7Edge(cfg)
	configureEdgeAuth(cfg.EdgeLegacyTokenAuth)
	account := newAccountServices(cfg, users, mfa, sessions, panelSettings, userTokens, auditLogs)
	registerRoutes(mux, cfg, agentClient, account, users, mfa, loginThrottle, auditLogs, apiTokens, licensePlans, servers, l4, l4Whitelist, l4Blacklist, l4LiveAttack, l4AttackStats, l7BlockEvents, securityEvents, serverTrafficStats, wafWhitelist, wafBlacklist, wafGeo, wafAntiCc, wafAntiHeader, wafInterval, wafSecond, wafResponse, wafUserAgent, upstreamServers, listeningPorts, cacheRules, compressSettings, blacklist, sites, wafRules, siteListeningPorts, originRoutes, l7Guard, l7Attacks, hostSamples, shieldSettings, shieldUserBlocks, shieldSharing, shieldFilters, shieldDecisions, shieldCLI, shieldFeeds, certIssuer, dbConn)
	registerNotificationRoutes(mux, notifications)
	registerWebhookRoutes(mux, panelWebhooks)
	registerAccountRoutes(mux, account)
	orderSvc := &orderService{
		cfg:                cfg,
		orders:             orders,
		users:              users,
		servers:            servers,
		sites:              sites,
		upstreams:          upstreamServers,
		siteListeningPorts: siteListeningPorts,
		l7Deps: siteL7Stores{
			wafWhitelist:       wafWhitelist,
			wafBlacklist:       wafBlacklist,
			wafGeo:             wafGeo,
			wafAntiCc:          wafAntiCc,
			wafAntiHeader:      wafAntiHeader,
			wafInterval:        wafInterval,
			wafSecond:          wafSecond,
			wafResponse:        wafResponse,
			wafUserAgent:       wafUserAgent,
			upstreamServers:    upstreamServers,
			cacheRules:         cacheRules,
			compressSettings:   compressSettings,
			siteListeningPorts: siteListeningPorts,
			originRoutes:       originRoutes,
			shieldSettings:     shieldSettings,
			shieldFilters:      shieldFilters,
			shieldUserBlocks:   shieldUserBlocks,
			shieldSharing:      shieldSharing,
		},
		certIssuer:    certIssuer,
		notifications: withWebhookNotifications(notifications),
		db:            dbConn,
	}
	registerOrderRoutes(mux, orderSvc)
	orderSvc.StartLicenseLifecycle(ctx)
	startAttackArchiveBackfill(ctx, servers, securityEvents, l7Attacks)
	viewerOwnedSiteIDs = orders.OwnedSiteIDs
	panelOrderStore = orders
	panelSiteStore = sites
	panelDeployLicenseBaseURL = strings.TrimSpace(cfg.DeployLicenseBaseURL)
	panelLicenseServerAPIKey = strings.TrimSpace(cfg.LicenseServerAPIKey)

	auditResolver := &auditResolver{users: users, servers: servers, sites: sites, wafRules: wafRules, tokens: apiTokens}

	panelPoolStats = dbConn.Stats

	handler := markHandlerStart(mux)
	handler = withLicenseGuard(orders, sites, handler)
	handler = withAuditLogging(auditLogs, auditResolver, handler)
	handler = withViewerScope(users, handler)
	handler = withAuth(cfg, apiTokens, sessions, panelSettings, handler)
	handler = withPublicBodyLimit(handler)
	handler = withCORS(cfg, handler)
	handler = withRequestLogging(handler)

	return handler
}
