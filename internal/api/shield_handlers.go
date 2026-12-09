package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"vue-project-backend/internal/store"
)

// shieldWindowQuery reads ?hours=&limit= for event lists (default: no window, 100 rows).
func shieldWindowQuery(r *http.Request) (int, int) {
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	return hours, limit
}

func queryFlag(value string) bool {
	return value == "1" || strings.EqualFold(value, "true")
}

// tryHandleSiteShield routes /sites/{id}/shield* panel APIs.
// Returns true when the path was handled.
func tryHandleSiteShield(
	w http.ResponseWriter,
	r *http.Request,
	sites store.SiteStore,
	servers store.ServerStore,
	shield store.ShieldSettingsStore,
	userBlocks store.ShieldUserBlockStore,
	sharing store.ShieldSharingStore,
	filters store.ShieldRequestFilterStore,
	decisions store.ShieldDecisionStore,
	cli store.ShieldCLIStore,
	l7Guard store.L7GuardStore,
	traffic store.ServerTrafficStatsStore,
	feeds store.ShieldFeedStore,
) bool {
	path := r.URL.Path
	if !strings.HasPrefix(path, "/sites/") || !strings.Contains(path, "/shield") {
		return false
	}

	l7Deps := siteL7Stores{
		shieldSettings:   shield,
		shieldFilters:    filters,
		shieldUserBlocks: userBlocks,
		shieldSharing:    sharing,
	}
	deps := shieldCLIDeps{
		sites: sites, servers: servers, shield: shield, userBlocks: userBlocks,
		sharing: sharing, filters: filters, decisions: decisions, cli: cli,
		l7Guard: l7Guard, traffic: traffic, l7Deps: l7Deps,
	}

	if siteID, ok := parseIDWithSuffix(path, "/sites/", "/shield/overview"); ok {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		handleShieldOverview(w, r, siteID, sites, servers, shield, decisions, feeds)
		return true
	}

	if siteID, blockID, ok := parseShieldUserBlockPath(path); ok {
		handleShieldUserBlocks(w, r, siteID, blockID, sites, servers, userBlocks, l7Deps)
		return true
	}

	if handled := tryHandleShieldOpsPaths(w, r, path, deps); handled {
		return true
	}

	if handled := tryHandleShieldSharingPaths(w, r, path, sites, servers, shield, sharing, l7Deps); handled {
		return true
	}

	if handled := tryHandleShieldFilterPaths(w, r, path, sites, servers, shield, filters, l7Deps); handled {
		return true
	}

	if handled := tryHandleShieldDecisionPaths(w, r, path, sites, decisions); handled {
		return true
	}

	if siteID, ok := parseIDWithSuffix(path, "/sites/", "/shield"); ok {
		switch r.Method {
		case http.MethodGet:
			settings, err := shield.Get(r.Context(), siteID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to load shield settings")
				return true
			}
			writeJSON(w, http.StatusOK, settings)
		case http.MethodPut:
			var payload store.ShieldSettings
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body")
				return true
			}
			if _, err := sites.Get(r.Context(), siteID); err != nil {
				if store.IsNotFound(err) {
					writeError(w, http.StatusNotFound, "site not found")
					return true
				}
				writeError(w, http.StatusInternalServerError, "failed to load site")
				return true
			}
			current, _ := shield.Get(r.Context(), siteID)
			// The plan is set by an admin (it will come from the site's license);
			// a customer save keeps the current one.
			if !requestIsAdmin(r) {
				payload.Tier = current.Tier
			}
			// Turning Shield on needs the Proxy Shield add-on; an admin may
			// still turn it on (trials, support).
			if payload.Enabled && !current.Enabled && !requestIsAdmin(r) && !shieldAddonLicensed(r.Context(), siteID) {
				writeError(w, http.StatusPaymentRequired, "Proxy Shield add-on is not licensed for this site — order it under Orders → Add-on")
				return true
			}
			// Limited cannot change Full-only fields unless upgrading tier to full in the same save.
			if current.Tier == store.ShieldTierLimited && payload.Tier != store.ShieldTierFull {
				payload.Tier = store.ShieldTierLimited
				if payload.WhitelistOnly || payload.MaintenanceMode ||
					payload.AttackMode != current.AttackMode ||
					payload.SmartMode != current.SmartMode ||
					payload.DenyDirectIP != current.DenyDirectIP {
					writeError(w, http.StatusForbidden, "this change requires Full shield plan")
					return true
				}
			}
			updated, err := shield.Upsert(r.Context(), siteID, payload)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to save shield settings")
				return true
			}
			if err := callL7UpdateShield(r.Context(), servers, sites, siteID, l7Deps); err != nil {
				writeError(w, http.StatusBadGateway, "failed to sync shield settings to edge")
				return true
			}
			writeJSON(w, http.StatusOK, updated)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return true
	}

	return false
}

// parseShieldUserBlockPath accepts /sites/{id}/shield/user-blocks[/{blockId}].
func parseShieldUserBlockPath(path string) (siteID, blockID int64, ok bool) {
	trimmed := strings.TrimPrefix(path, "/sites/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 3 || parts[1] != "shield" || parts[2] != "user-blocks" {
		return 0, 0, false
	}
	siteID, ok = parsePositiveInt(parts[0])
	if !ok {
		return 0, 0, false
	}
	if len(parts) == 3 {
		return siteID, 0, true
	}
	if len(parts) == 4 {
		blockID, ok = parsePositiveInt(parts[3])
		if !ok {
			return 0, 0, false
		}
		return siteID, blockID, true
	}
	return 0, 0, false
}

func handleShieldUserBlocks(
	w http.ResponseWriter,
	r *http.Request,
	siteID, blockID int64,
	sites store.SiteStore,
	servers store.ServerStore,
	userBlocks store.ShieldUserBlockStore,
	l7Deps siteL7Stores,
) {
	if _, err := sites.Get(r.Context(), siteID); err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "site not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load site")
		return
	}

	switch r.Method {
	case http.MethodGet:
		if blockID != 0 {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		list, err := userBlocks.ListBySite(r.Context(), siteID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load user blocks")
			return
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if blockID != 0 {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		var payload store.ShieldUserBlockInput
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		created, err := userBlocks.Create(r.Context(), siteID, payload)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := callL7UpdateShield(r.Context(), servers, sites, siteID, l7Deps); err != nil {
			writeError(w, http.StatusBadGateway, "failed to sync user block to edge")
			return
		}
		writeJSON(w, http.StatusCreated, created)
	case http.MethodDelete:
		if blockID == 0 {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		if err := userBlocks.Delete(r.Context(), siteID, blockID); err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusNotFound, "user block not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to delete user block")
			return
		}
		if err := callL7UpdateShield(r.Context(), servers, sites, siteID, l7Deps); err != nil {
			writeError(w, http.StatusBadGateway, "failed to sync user block removal to edge")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func handleShieldOverview(
	w http.ResponseWriter,
	r *http.Request,
	siteID int64,
	sites store.SiteStore,
	servers store.ServerStore,
	shield store.ShieldSettingsStore,
	decisions store.ShieldDecisionStore,
	feeds store.ShieldFeedStore,
) {
	site, err := sites.Get(r.Context(), siteID)
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "site not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load site")
		return
	}
	settings, err := shield.Get(r.Context(), siteID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load shield settings")
		return
	}

	edges := make([]store.ShieldEdgeBrief, 0, len(site.ServerIDs))
	edgeNames := map[int64]string{}
	anyL4Running := false
	anyL7Running := false
	for _, edgeID := range site.ServerIDs {
		brief := store.ShieldEdgeBrief{ID: edgeID, Name: "Edge"}
		if edge, err := servers.GetView(r.Context(), edgeID); err == nil {
			brief.Name = edge.Name
			edgeNames[edgeID] = edge.Name
			brief.L4Status = edge.L4Status
			brief.L7Status = edge.L7Status
			if isRuntimeUp(edge.L4Status) {
				anyL4Running = true
			}
			if isRuntimeUp(edge.L7Status) {
				anyL7Running = true
			}
		}
		edges = append(edges, brief)
	}

	feedStatuses := []store.ShieldFeedStatus{}
	if feeds != nil {
		feedStatuses, _ = feeds.ListByServers(r.Context(), site.ServerIDs)
	}

	layers := []store.ShieldLayerChip{
		firewallChip(anyL4Running, len(edges)),
		badIPChip(feedStatuses),
		rateLimitChip(settings),
		scanChip(settings),
		withAttackArmed(attackModeChip(settings, anyL7Running), settings, siteAttackArmed(r.Context(), decisions, siteID, edgeNames, time.Now())),
		sharingChip(settings),
	}
	if settings.Enabled {
		layers = append(layers, macScanChip(settings))
	}

	notes := []string{}
	if len(edges) == 0 {
		notes = append(notes, "No edges assigned.")
	}

	writeJSON(w, http.StatusOK, store.ShieldOverview{
		SiteID:   siteID,
		Domain:   site.Domain,
		Settings: settings,
		Layers:   layers,
		Edges:    edges,
		Notes:    notes,
		Addon:    shieldAddonState(r.Context(), siteID),
	})
}

func isRuntimeUp(status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	return s == "running" || s == "active"
}

func firewallChip(l4Up bool, edgeCount int) store.ShieldLayerChip {
	chip := store.ShieldLayerChip{
		ID:     "firewall",
		Label:  "Firewall",
		Source: "sparta",
	}
	switch {
	case edgeCount == 0:
		chip.State = "pending"
		chip.Detail = "No edge assigned"
	case l4Up:
		chip.State = "ok"
		chip.Detail = "Sparta / XDP running"
	default:
		chip.State = "warn"
		chip.Detail = "L4 not running"
	}
	return chip
}

// feedStaleAfter: edges sync the shared feeds hourly.
const feedStaleAfter = 3 * time.Hour

func badIPChip(statuses []store.ShieldFeedStatus) store.ShieldLayerChip {
	chip := store.ShieldLayerChip{
		ID:     "bad_ip_lists",
		Label:  "Bad IP lists",
		State:  "pending",
		Detail: "Waiting for edge report",
		Source: "feeds",
	}
	if len(statuses) == 0 {
		return chip
	}
	bestOK := false
	total := 0
	tor := 0
	var newest *time.Time
	for _, s := range statuses {
		if s.OK {
			bestOK = true
		}
		if s.TotalCIDRs > total {
			total = s.TotalCIDRs
		}
		if s.Feeds["tor"] > tor {
			tor = s.Feeds["tor"]
		}
		// Freshness counts only edges whose lists are good: an ok edge whose
		// sync died must not hide behind a fresh failing one.
		if s.OK && s.UpdatedAt != nil && (newest == nil || s.UpdatedAt.After(*newest)) {
			newest = s.UpdatedAt
		}
	}
	if bestOK {
		chip.State = "ok"
		chip.Detail = fmt.Sprintf("%d CIDRs synced", total)
		if tor > 0 {
			chip.Detail += fmt.Sprintf(" · %d Tor exits", tor)
		}
		// Edges sync hourly; three missed syncs means the lists are going stale.
		if newest != nil {
			if age := time.Since(*newest); age > feedStaleAfter {
				chip.State = "warn"
				chip.Detail += fmt.Sprintf(" · last sync %s ago", age.Round(time.Hour))
			}
		}
		return chip
	}
	chip.State = "warn"
	chip.Detail = "Feeds reported ok=false"
	return chip
}

// shieldAddonOffDetail labels chips for checks that belong to the Proxy Shield
// add-on (the Xtream profile) when a site has it off.
const shieldAddonOffDetail = "Proxy Shield add-on off"

func rateLimitChip(settings store.ShieldSettings) store.ShieldLayerChip {
	// The per-IP API limit is part of the Xtream profile; WAF rate limits are separate.
	if !settings.Enabled {
		return store.ShieldLayerChip{ID: "rate_limit", Label: "Rate limit", State: "off", Detail: shieldAddonOffDetail, Source: "shield"}
	}
	return store.ShieldLayerChip{
		ID:     "rate_limit",
		Label:  "Rate limit",
		State:  "ok",
		Detail: fmt.Sprintf("%d / IP / min (Xtream API)", settings.APILimitPerIPMinute),
		Source: "shield",
	}
}

func scanChip(settings store.ShieldSettings) store.ShieldLayerChip {
	chip := store.ShieldLayerChip{
		ID:     "scan_protection",
		Label:  "Scan protection",
		Source: "waf",
	}
	if settings.ScanTrapEnabled {
		chip.State = "ok"
		chip.Detail = fmt.Sprintf("Traps on · ban %d min", settings.ScanTrapBanMin)
	} else {
		chip.State = "off"
		chip.Detail = "Disabled"
	}
	return chip
}

func sharingChip(settings store.ShieldSettings) store.ShieldLayerChip {
	chip := store.ShieldLayerChip{ID: "sharing", Label: "Account sharing", Source: "shield"}
	if !settings.Enabled {
		chip.State = "off"
		chip.Detail = shieldAddonOffDetail
		return chip
	}
	if !settings.SharingEnabled {
		chip.State = "off"
		chip.Detail = "Disabled"
		return chip
	}
	chip.State = "ok"
	chip.Detail = fmt.Sprintf("Close at %d IPs / %d min", settings.SharingCloseIPs, settings.SharingWindowMinutes)
	return chip
}

func macScanChip(settings store.ShieldSettings) store.ShieldLayerChip {
	chip := store.ShieldLayerChip{ID: "mac_scan", Label: "Device-ID scan", Source: "shield"}
	if !settings.MacScanEnabled {
		chip.State = "off"
		chip.Detail = "Disabled"
		return chip
	}
	chip.State = "ok"
	chip.Detail = fmt.Sprintf("Ban at %d MACs / %ds", settings.MacScanLimit, settings.MacScanWindowS)
	return chip
}

func attackModeChip(settings store.ShieldSettings, l7Up bool) store.ShieldLayerChip {
	// Enforced per site by the edges' Athens (resty.site_attack), separate
	// from the per-edge L7 Guard detector.
	chip := store.ShieldLayerChip{
		ID:     "attack_mode",
		Label:  "Attack mode",
		Source: "athens",
	}
	switch settings.AttackMode {
	case store.ShieldAttackModeOff:
		chip.State = "off"
		chip.Detail = "Off"
		return chip
	case store.ShieldAttackModeAlways:
		chip.State = "ok"
		chip.Detail = "Always on · new IPs limited"
	default:
		chip.State = "ok"
		chip.Detail = fmt.Sprintf("Auto · %d rpm / %.0f×", settings.AttackThresholdRPM, settings.AttackMultiple)
	}
	if !l7Up {
		chip.State = "warn"
		chip.Detail += " · no L7 edge running"
	}
	return chip
}

// armedAttack is the per-site Attack mode state the edges last reported.
type armedAttack struct {
	Since time.Time
	Edges []string
}

// attackArmedFresh bounds how long an "armed" or "peak" report without a
// later "ended" counts: an edge that restarts mid-attack loses its state and
// never reports the end, and peaks are only reported when the rate grows.
const attackArmedFresh = 3 * time.Hour

// siteAttackArmed reads the latest attack_state decision of each edge of the
// site; the site is armed on the edges whose latest report is armed or peak.
func siteAttackArmed(ctx context.Context, decisions store.ShieldDecisionStore, siteID int64, edgeNames map[int64]string, now time.Time) *armedAttack {
	if decisions == nil {
		return nil
	}
	rows, err := decisions.List(ctx, siteID, store.ShieldDecisionFilter{
		Decision: shieldDecisionAttackState,
		Hours:    int(attackArmedFresh / time.Hour),
		Limit:    200,
	})
	if err != nil || len(rows) == 0 {
		return nil
	}
	// rows are newest first; the first row of an edge is its latest state,
	// and for an armed edge the armed report is the oldest of its run.
	latest := map[int64]string{}
	start := map[int64]time.Time{}
	open := map[int64]bool{}
	for _, row := range rows {
		phase := attackStatePhase(row.Detail)
		if _, seen := latest[row.ServerID]; !seen {
			latest[row.ServerID] = phase
			open[row.ServerID] = phase == "armed" || phase == "peak"
		}
		if open[row.ServerID] {
			if phase == "ended" {
				open[row.ServerID] = false
				continue
			}
			if phase == "armed" {
				// Start of the current run; older rows belong to earlier runs.
				start[row.ServerID] = row.CreatedAt
				open[row.ServerID] = false
			}
		}
	}
	out := &armedAttack{}
	for serverID, phase := range latest {
		if phase != "armed" && phase != "peak" {
			continue
		}
		since, ok := start[serverID]
		if !ok || now.Sub(since) > attackArmedFresh {
			continue
		}
		if out.Since.IsZero() || since.Before(out.Since) {
			out.Since = since
		}
		name := edgeNames[serverID]
		if name == "" {
			name = fmt.Sprintf("edge %d", serverID)
		}
		out.Edges = append(out.Edges, name)
	}
	if len(out.Edges) == 0 {
		return nil
	}
	sort.Strings(out.Edges)
	return out
}

// withAttackArmed marks the Attack mode chip while edges report the site armed.
func withAttackArmed(chip store.ShieldLayerChip, settings store.ShieldSettings, armed *armedAttack) store.ShieldLayerChip {
	if armed == nil || settings.AttackMode == store.ShieldAttackModeOff {
		return chip
	}
	chip.State = "warn"
	chip.Detail = fmt.Sprintf("Armed now · since %s UTC on %s", armed.Since.UTC().Format("15:04"), strings.Join(armed.Edges, ", "))
	return chip
}

func tryHandleShieldSharingPaths(
	w http.ResponseWriter,
	r *http.Request,
	path string,
	sites store.SiteStore,
	servers store.ServerStore,
	shield store.ShieldSettingsStore,
	sharing store.ShieldSharingStore,
	l7Deps siteL7Stores,
) bool {
	trimmed := strings.TrimPrefix(path, "/sites/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 3 || parts[1] != "shield" {
		return false
	}
	siteID, ok := parsePositiveInt(parts[0])
	if !ok {
		return false
	}

	switch {
	case len(parts) == 3 && parts[2] == "sharing-events":
		if err := ensureSiteExists(w, r, sites, siteID); err != nil {
			return true
		}
		switch r.Method {
		case http.MethodGet:
			hours, limit := shieldWindowQuery(r)
			list, err := sharing.ListEvents(r.Context(), siteID, hours, limit)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to load sharing events")
				return true
			}
			writeJSON(w, http.StatusOK, list)
		case http.MethodPost:
			var payload store.ShieldSharingEventInput
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body")
				return true
			}
			payload.SiteID = siteID
			created, err := sharing.CreateEvent(r.Context(), 0, payload)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return true
			}
			writeJSON(w, http.StatusCreated, created)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return true

	case len(parts) == 3 && parts[2] == "closed-users":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, sites, siteID); err != nil {
			return true
		}
		list, err := sharing.ListClosed(r.Context(), siteID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load closed users")
			return true
		}
		writeJSON(w, http.StatusOK, list)
		return true

	case len(parts) == 5 && parts[2] == "closed-users" && parts[4] == "reopen":
		closedID, ok := parsePositiveInt(parts[3])
		if !ok {
			writeError(w, http.StatusNotFound, "not found")
			return true
		}
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, sites, siteID); err != nil {
			return true
		}
		settings, err := shield.Get(r.Context(), siteID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load shield settings")
			return true
		}
		updated, err := sharing.Reopen(r.Context(), siteID, closedID, settings.SharingMaxReopen)
		if err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusNotFound, "closed user not found")
				return true
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return true
		}
		// Push refreshed closed_users so edge clears the local gate (or keeps permanent).
		if err := callL7UpdateShield(r.Context(), servers, sites, siteID, l7Deps); err != nil {
			writeError(w, http.StatusBadGateway, "failed to sync reopened user to edge")
			return true
		}
		writeJSON(w, http.StatusOK, updated)
		return true

	case len(parts) == 3 && parts[2] == "mac-scans":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, sites, siteID); err != nil {
			return true
		}
		hours, limit := shieldWindowQuery(r)
		list, err := sharing.ListMacScans(r.Context(), siteID, hours, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load mac scan events")
			return true
		}
		writeJSON(w, http.StatusOK, list)
		return true

	}
	return false
}

func ensureSiteExists(w http.ResponseWriter, r *http.Request, sites store.SiteStore, siteID int64) error {
	if _, err := sites.Get(r.Context(), siteID); err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "site not found")
			return err
		}
		writeError(w, http.StatusInternalServerError, "failed to load site")
		return err
	}
	return nil
}

func tryHandleShieldDecisionPaths(
	w http.ResponseWriter,
	r *http.Request,
	path string,
	sites store.SiteStore,
	decisions store.ShieldDecisionStore,
) bool {
	trimmed := strings.TrimPrefix(path, "/sites/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 3 || parts[1] != "shield" {
		return false
	}
	siteID, ok := parsePositiveInt(parts[0])
	if !ok {
		return false
	}

	switch {
	case len(parts) == 3 && parts[2] == "decisions":
		if err := ensureSiteExists(w, r, sites, siteID); err != nil {
			return true
		}
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			hours, _ := strconv.Atoi(q.Get("hours"))
			limit, _ := strconv.Atoi(q.Get("limit"))
			filter := store.ShieldDecisionFilter{
				IP:          q.Get("ip"),
				Decision:    q.Get("decision"),
				BlockedOnly: queryFlag(q.Get("blocked")),
				Hours:       hours,
				Limit:       limit,
			}
			if raw := q.Get("dry"); raw != "" {
				dry := queryFlag(raw)
				filter.DryRun = &dry
			}
			list, err := decisions.List(r.Context(), siteID, filter)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to load decisions")
				return true
			}
			writeJSON(w, http.StatusOK, list)
		case http.MethodPost:
			var payload store.ShieldDecisionInput
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON body")
				return true
			}
			payload.SiteID = siteID
			created, err := decisions.Create(r.Context(), 0, payload)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return true
			}
			writeJSON(w, http.StatusCreated, created)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return true
	case len(parts) == 3 && parts[2] == "decision-summary":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, sites, siteID); err != nil {
			return true
		}
		hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
		summary, err := decisions.Summary(r.Context(), siteID, hours, queryFlag(r.URL.Query().Get("dry")))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load decision summary")
			return true
		}
		writeJSON(w, http.StatusOK, summary)
		return true
	case len(parts) == 3 && parts[2] == "decision-top-ips":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, sites, siteID); err != nil {
			return true
		}
		hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		list, err := decisions.TopIPs(r.Context(), siteID, hours, limit)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load top refused IPs")
			return true
		}
		writeJSON(w, http.StatusOK, list)
		return true
	}
	return false
}

func tryHandleShieldFilterPaths(
	w http.ResponseWriter,
	r *http.Request,
	path string,
	sites store.SiteStore,
	servers store.ServerStore,
	shield store.ShieldSettingsStore,
	filters store.ShieldRequestFilterStore,
	l7Deps siteL7Stores,
) bool {
	trimmed := strings.TrimPrefix(path, "/sites/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 3 || parts[1] != "shield" || parts[2] != "filters" {
		return false
	}
	siteID, ok := parsePositiveInt(parts[0])
	if !ok {
		return false
	}
	if err := ensureSiteExists(w, r, sites, siteID); err != nil {
		return true
	}

	var filterID int64
	if len(parts) == 4 {
		filterID, ok = parsePositiveInt(parts[3])
		if !ok {
			writeError(w, http.StatusNotFound, "not found")
			return true
		}
	} else if len(parts) != 3 {
		writeError(w, http.StatusNotFound, "not found")
		return true
	}

	if r.Method != http.MethodGet {
		settings, err := shield.Get(r.Context(), siteID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load shield settings")
			return true
		}
		if !shieldFeatureAllowed(settings, "filters") {
			writeError(w, http.StatusForbidden, "request filters require Full shield plan")
			return true
		}
	}

	switch r.Method {
	case http.MethodGet:
		if filterID != 0 {
			writeError(w, http.StatusNotFound, "not found")
			return true
		}
		list, err := filters.ListBySite(r.Context(), siteID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load filters")
			return true
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		if filterID != 0 {
			writeError(w, http.StatusNotFound, "not found")
			return true
		}
		var payload store.ShieldRequestFilterInput
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return true
		}
		created, err := filters.Create(r.Context(), siteID, payload)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return true
		}
		if err := callL7UpdateShield(r.Context(), servers, sites, siteID, l7Deps); err != nil {
			writeError(w, http.StatusBadGateway, "failed to sync filter to edge")
			return true
		}
		writeJSON(w, http.StatusCreated, created)
	case http.MethodPut:
		if filterID == 0 {
			writeError(w, http.StatusNotFound, "not found")
			return true
		}
		var payload store.ShieldRequestFilterInput
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return true
		}
		updated, err := filters.Update(r.Context(), siteID, filterID, payload)
		if err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusNotFound, "filter not found")
				return true
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return true
		}
		if err := callL7UpdateShield(r.Context(), servers, sites, siteID, l7Deps); err != nil {
			writeError(w, http.StatusBadGateway, "failed to sync filter to edge")
			return true
		}
		writeJSON(w, http.StatusOK, updated)
	case http.MethodDelete:
		if filterID == 0 {
			writeError(w, http.StatusNotFound, "not found")
			return true
		}
		if err := filters.Delete(r.Context(), siteID, filterID); err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusNotFound, "filter not found")
				return true
			}
			writeError(w, http.StatusInternalServerError, "failed to delete filter")
			return true
		}
		if err := callL7UpdateShield(r.Context(), servers, sites, siteID, l7Deps); err != nil {
			writeError(w, http.StatusBadGateway, "failed to sync filter removal to edge")
			return true
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
	return true
}
