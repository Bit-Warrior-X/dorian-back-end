package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"vue-project-backend/internal/store"
)

type shieldCLIRequest struct {
	Command string `json:"command"`
}

type shieldAskRequest struct {
	Question string `json:"question"`
}

type shieldCLIDeps struct {
	sites      store.SiteStore
	servers    store.ServerStore
	shield     store.ShieldSettingsStore
	userBlocks store.ShieldUserBlockStore
	sharing    store.ShieldSharingStore
	filters    store.ShieldRequestFilterStore
	decisions  store.ShieldDecisionStore
	cli        store.ShieldCLIStore
	l7Guard    store.L7GuardStore
	traffic    store.ServerTrafficStatsStore
	l7Deps     siteL7Stores
}

func tryHandleShieldOpsPaths(
	w http.ResponseWriter,
	r *http.Request,
	path string,
	deps shieldCLIDeps,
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
	case len(parts) == 3 && parts[2] == "cli":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, deps.sites, siteID); err != nil {
			return true
		}
		var payload shieldCLIRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return true
		}
		output, okRun := runShieldCLI(r, siteID, strings.TrimSpace(payload.Command), deps)
		actor := auditActorFromRequest(r)
		userID := int64(0)
		if actor.UserID != nil {
			userID = *actor.UserID
		}
		_ = deps.cli.Log(r.Context(), siteID, userID, payload.Command, output, okRun)
		status := http.StatusOK
		if !okRun {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]any{"ok": okRun, "output": output})
		return true

	case len(parts) == 3 && parts[2] == "cli-audit":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, deps.sites, siteID); err != nil {
			return true
		}
		list, err := deps.cli.ListAudit(r.Context(), siteID, 50)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load cli audit")
			return true
		}
		writeJSON(w, http.StatusOK, list)
		return true

	case len(parts) == 3 && parts[2] == "ask":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, deps.sites, siteID); err != nil {
			return true
		}
		var payload shieldAskRequest
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return true
		}
		answer := answerShieldQuestion(r, siteID, payload.Question, deps)
		writeJSON(w, http.StatusOK, map[string]any{
			"answer":   answer,
			"readOnly": true,
		})
		return true

	case len(parts) == 3 && parts[2] == "traffic":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, deps.sites, siteID); err != nil {
			return true
		}
		writeJSON(w, http.StatusOK, buildShieldTraffic(r, siteID, deps))
		return true

	case len(parts) == 3 && parts[2] == "backups":
		if err := ensureSiteExists(w, r, deps.sites, siteID); err != nil {
			return true
		}
		switch r.Method {
		case http.MethodGet:
			list, err := deps.cli.ListBackups(r.Context(), siteID, 30)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to list backups")
				return true
			}
			// Omit heavy payload in list.
			slim := make([]map[string]any, 0, len(list))
			for _, b := range list {
				slim = append(slim, map[string]any{
					"id": b.ID, "siteId": b.SiteID, "label": b.Label, "createdAt": b.CreatedAt,
				})
			}
			writeJSON(w, http.StatusOK, slim)
		case http.MethodPost:
			payload, err := buildShieldBackupPayload(r, siteID, deps)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return true
			}
			created, err := deps.cli.CreateBackup(r.Context(), siteID, "", payload)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "failed to create backup")
				return true
			}
			writeJSON(w, http.StatusCreated, map[string]any{
				"id": created.ID, "siteId": created.SiteID, "label": created.Label, "createdAt": created.CreatedAt,
			})
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return true

	case len(parts) == 5 && parts[2] == "backups" && parts[4] == "restore":
		backupID, ok := parsePositiveInt(parts[3])
		if !ok {
			writeError(w, http.StatusNotFound, "not found")
			return true
		}
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return true
		}
		if err := ensureSiteExists(w, r, deps.sites, siteID); err != nil {
			return true
		}
		if err := restoreShieldBackup(r, siteID, backupID, deps); err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusNotFound, "backup not found")
				return true
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return true
	}
	return false
}

func runShieldCLI(r *http.Request, siteID int64, command string, deps shieldCLIDeps) (string, bool) {
	if command == "" {
		return "empty command — try: help", false
	}
	fields := strings.Fields(command)
	verb := strings.ToLower(fields[0])
	args := fields[1:]

	settings, err := deps.shield.Get(r.Context(), siteID)
	if err != nil {
		return "failed to load settings", false
	}

	switch verb {
	case "help", "?":
		return strings.TrimSpace(`
ready commands:
  help
  status
  settings
  attack-mode [off|auto|always]
  whitelist-only [on|off]
  maintenance [on|off]
  user-blocks
  closed-users
  decisions [ip]
  sharing-events
  filters
  backups
`), true

	case "status":
		overviewLines := []string{
			fmt.Sprintf("tier=%s attackMode=%s smartMode=%s", settings.Tier, settings.AttackMode, settings.SmartMode),
			fmt.Sprintf("whitelistOnly=%v maintenance=%v scanTraps=%v", settings.WhitelistOnly, settings.MaintenanceMode, settings.ScanTrapEnabled),
			shieldAddonStatusLine(settings),
		}
		site, _ := deps.sites.Get(r.Context(), siteID)
		if site.Domain != "" {
			overviewLines = append([]string{"domain="+site.Domain}, overviewLines...)
		}
		return strings.Join(overviewLines, "\n"), true

	case "settings":
		raw, _ := json.MarshalIndent(settings, "", "  ")
		return string(raw), true

	case "attack-mode":
		if len(args) == 0 {
			return "attackMode="+settings.AttackMode, true
		}
		if settings.Tier == store.ShieldTierLimited {
			return "attack-mode settings require Full plan", false
		}
		mode := strings.ToLower(args[0])
		if mode != store.ShieldAttackModeOff && mode != store.ShieldAttackModeAuto && mode != store.ShieldAttackModeAlways {
			return "usage: attack-mode [off|auto|always]", false
		}
		settings.AttackMode = mode
		if _, err := deps.shield.Upsert(r.Context(), siteID, settings); err != nil {
			return err.Error(), false
		}
		if err := callL7UpdateShield(r.Context(), deps.servers, deps.sites, siteID, deps.l7Deps); err != nil {
			return "saved locally but edge sync failed: " + err.Error(), false
		}
		return "attackMode set to " + mode, true

	case "whitelist-only":
		if len(args) == 0 {
			return fmt.Sprintf("whitelistOnly=%v", settings.WhitelistOnly), true
		}
		if settings.Tier == store.ShieldTierLimited {
			return "whitelist-only requires Full plan", false
		}
		on, ok := parseOnOff(args[0])
		if !ok {
			return "usage: whitelist-only [on|off]", false
		}
		settings.WhitelistOnly = on
		if _, err := deps.shield.Upsert(r.Context(), siteID, settings); err != nil {
			return err.Error(), false
		}
		if err := callL7UpdateShield(r.Context(), deps.servers, deps.sites, siteID, deps.l7Deps); err != nil {
			return "saved locally but edge sync failed: " + err.Error(), false
		}
		return fmt.Sprintf("whitelistOnly=%v", on), true

	case "maintenance":
		if len(args) == 0 {
			return fmt.Sprintf("maintenanceMode=%v", settings.MaintenanceMode), true
		}
		if settings.Tier == store.ShieldTierLimited {
			return "maintenance requires Full plan", false
		}
		on, ok := parseOnOff(args[0])
		if !ok {
			return "usage: maintenance [on|off]", false
		}
		settings.MaintenanceMode = on
		if _, err := deps.shield.Upsert(r.Context(), siteID, settings); err != nil {
			return err.Error(), false
		}
		if err := callL7UpdateShield(r.Context(), deps.servers, deps.sites, siteID, deps.l7Deps); err != nil {
			return "saved locally but edge sync failed: " + err.Error(), false
		}
		return fmt.Sprintf("maintenanceMode=%v", on), true

	case "user-blocks":
		list, err := deps.userBlocks.ListBySite(r.Context(), siteID)
		if err != nil {
			return err.Error(), false
		}
		if len(list) == 0 {
			return "(none)", true
		}
		lines := make([]string, 0, len(list))
		for _, b := range list {
			perm := "temp"
			if b.Permanent {
				perm = "permanent"
			}
			lines = append(lines, fmt.Sprintf("%d %s %s %s", b.ID, b.Username, perm, b.Reason))
		}
		return strings.Join(lines, "\n"), true

	case "closed-users":
		list, err := deps.sharing.ListClosed(r.Context(), siteID)
		if err != nil {
			return err.Error(), false
		}
		if len(list) == 0 {
			return "(none)", true
		}
		lines := make([]string, 0, len(list))
		for _, b := range list {
			lines = append(lines, fmt.Sprintf("%d %s %s closes=%d reopens=%d", b.ID, b.Username, b.Status, b.CloseCount, b.ReopenCount))
		}
		return strings.Join(lines, "\n"), true

	case "decisions":
		ip := ""
		if len(args) > 0 {
			ip = args[0]
		}
		list, err := deps.decisions.List(r.Context(), siteID, store.ShieldDecisionFilter{IP: ip, BlockedOnly: true, Limit: 20})
		if err != nil {
			return err.Error(), false
		}
		if len(list) == 0 {
			return "(none)", true
		}
		lines := make([]string, 0, len(list))
		for _, d := range list {
			dry := ""
			if d.DryRun {
				dry = " dry"
			}
			lines = append(lines, fmt.Sprintf("%s %s%s %s", d.IP, d.Decision, dry, d.Path))
		}
		return strings.Join(lines, "\n"), true

	case "sharing-events":
		list, err := deps.sharing.ListEvents(r.Context(), siteID, 0, 20)
		if err != nil {
			return err.Error(), false
		}
		if len(list) == 0 {
			return "(none)", true
		}
		lines := make([]string, 0, len(list))
		for _, e := range list {
			lines = append(lines, fmt.Sprintf("%s %s ips=%d providers=%d", e.Username, e.Kind, e.IPCount, e.ProviderCount))
		}
		return strings.Join(lines, "\n"), true

	case "filters":
		list, err := deps.filters.ListBySite(r.Context(), siteID)
		if err != nil {
			return err.Error(), false
		}
		if len(list) == 0 {
			return "(none)", true
		}
		lines := make([]string, 0, len(list))
		for _, f := range list {
			mode := "enforce"
			if f.DryRun {
				mode = "dry-run"
			}
			lines = append(lines, fmt.Sprintf("%d %s %s %s %s [%s]", f.ID, f.MatchField, f.MatchOp, f.MatchValue, mode, map[bool]string{true: "on", false: "off"}[f.Enabled]))
		}
		return strings.Join(lines, "\n"), true

	case "backups":
		list, err := deps.cli.ListBackups(r.Context(), siteID, 10)
		if err != nil {
			return err.Error(), false
		}
		if len(list) == 0 {
			return "(none) — use the Backups UI or POST /shield/backups", true
		}
		lines := make([]string, 0, len(list))
		for _, b := range list {
			lines = append(lines, fmt.Sprintf("%d %s %s", b.ID, b.Label, b.CreatedAt.Format(time.RFC3339)))
		}
		return strings.Join(lines, "\n"), true

	default:
		return "unknown command — try: help", false
	}
}

func parseOnOff(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "1", "yes":
		return true, true
	case "off", "false", "0", "no":
		return false, true
	default:
		return false, false
	}
}

func shieldAddonStatusLine(settings store.ShieldSettings) string {
	if !settings.Enabled {
		return "addon=off (general edge rules only)"
	}
	return fmt.Sprintf("addon=%s apiLimit=%d/min concurrent ip/account=%d/%d sharing=%v macScan=%v",
		settings.Profile, settings.APILimitPerIPMinute, settings.ConcurrentStreamsIP, settings.ConcurrentStreamsUser,
		settings.SharingEnabled, settings.MacScanEnabled)
}

func answerShieldQuestion(r *http.Request, siteID int64, question string, deps shieldCLIDeps) string {
	q := strings.ToLower(strings.TrimSpace(question))
	if q == "" {
		return "Ask about Attack mode, sharing, whitelist-only, maintenance, filters, or dry-run. I only explain — I never change settings."
	}
	settings, _ := deps.shield.Get(r.Context(), siteID)

	switch {
	case strings.Contains(q, "attack"):
		return fmt.Sprintf("This site's attack mode is saved as %q (auto: above %d requests/min or %.0f× your usual level). While armed, IPs new to the site may send 60 requests per 10 s (more are refused, 180 bans the IP for 10 minutes); visitors who already had answers are not limited, so viewers keep watching. The normal level is learned over the first 10 minutes of traffic. Start, peaks and end show up as alarms and in the decision log. L7 Guard (Edge settings) still runs per edge on top.", settings.AttackMode, settings.AttackThresholdRPM, settings.AttackMultiple)
	case strings.Contains(q, "add-on") || strings.Contains(q, "addon") || strings.Contains(q, "xtream") || strings.Contains(q, "iptv") || strings.Contains(q, "profile"):
		if !settings.Enabled {
			return "The Proxy Shield add-on is off for this site, so only the WAF and its general edge rules apply. Turn it on under Proxy Shield → Setup and pick the Xtream / IPTV profile for an Xtream Codes or XUI panel."
		}
		return "The Proxy Shield add-on is on with the Xtream / IPTV profile: account sharing, user blocks, device-ID scans, stream and API limits run on the edge for this site."
	case strings.Contains(q, "shar") && !settings.Enabled:
		return "Sharing detection is part of the Proxy Shield add-on (Xtream / IPTV profile), which is off for this site."
	case strings.Contains(q, "shar"):
		return fmt.Sprintf("Sharing detection watches how many IPs/providers use one username in an hour. Alert at %d IPs / %d providers; close at %d / %d for %d hours. Reopen at most %d times before permanent close. I cannot reopen accounts — use the Sharing tab Open button.", settings.SharingAlertIPs, settings.SharingAlertProviders, settings.SharingCloseIPs, settings.SharingCloseProviders, settings.SharingCloseHours, settings.SharingMaxReopen)
	case strings.Contains(q, "whitelist"):
		return fmt.Sprintf("Whitelist-only is %v. When on, only IPs on the WAF whitelist get in. Maintenance mode is %v. Both are under WAF → Access mode.", settings.WhitelistOnly, settings.MaintenanceMode)
	case strings.Contains(q, "maintenance"):
		return fmt.Sprintf("Maintenance mode is %v. Outside the whitelist, visitors would get a 503 with: %q", settings.MaintenanceMode, settings.MaintenanceMessage)
	case strings.Contains(q, "dry") || strings.Contains(q, "filter"):
		return "Request filters (WAF → Edge rules) can match User-Agent, referrer, path, query, method, or empty UA. Dry-run logs a decision without blocking. Flip a filter to Enforce when you are ready."
	case strings.Contains(q, "mac"):
		if !settings.Enabled {
			return "Device-ID (MAC) scan protection is part of the Proxy Shield add-on (Xtream / IPTV profile), which is off for this site."
		}
		return fmt.Sprintf("Device-ID (MAC) scan protection is %v. An IP trying more than %d device IDs in %ds is banned for %d minutes.", settings.MacScanEnabled, settings.MacScanLimit, settings.MacScanWindowS, settings.MacScanBanMin)
	case strings.Contains(q, "asn") || strings.Contains(q, "vpn") || strings.Contains(q, "tor"):
		return fmt.Sprintf("Network type: block VPN=%v Tor=%v datacenter=%v. ASN allow=%v deny=%v. Country GEO still lives under Protect (WAF).", settings.BlockVPN, settings.BlockTor, settings.BlockDatacenter, settings.AsnAllow, settings.AsnDeny)
	case strings.Contains(q, "plan") || strings.Contains(q, "limited") || strings.Contains(q, "full"):
		return fmt.Sprintf("This site's shield tier is %q. Limited can manage whitelist/ban views, sharing list, traffic, and the assistant. Full unlocks whitelist-only, maintenance, protection settings, filters, smart detection, and auto-ban policy.", settings.Tier)
	case strings.Contains(q, "cli") || strings.Contains(q, "command"):
		return "Open the CLI tab and type help. Ready commands cover status, attack-mode, lists, and decisions. Every command is audited."
	default:
		return "I can explain the Proxy Shield add-on, Attack mode, sharing, whitelist-only, maintenance, filters/dry-run, device-ID scans, ASN/VPN, plans, and the CLI. Ask one of those — I never change settings."
	}
}

func buildShieldTraffic(r *http.Request, siteID int64, deps shieldCLIDeps) map[string]any {
	out := map[string]any{
		"siteId":  siteID,
		"range":   "24h",
		"note":    "Built from panel traffic stats when available; otherwise zeros until edge reports.",
		"topCountries": []any{},
		"topAgents":    []any{},
		"statusCodes":  []any{},
	}
	if deps.traffic == nil {
		return out
	}
	end := time.Now().UTC()
	start := end.Add(-24 * time.Hour)
	scope := store.TrafficScope{SiteID: siteID}
	if rows, err := deps.traffic.ListCountryRequestsByRequests(r.Context(), start, end, scope, 8); err == nil {
		out["topCountries"] = rows
	}
	if rows, err := deps.traffic.ListTopUserAgents(r.Context(), start, end, scope, 8); err == nil {
		out["topAgents"] = rows
	}
	if rows, err := deps.traffic.ListStatusCodes(r.Context(), start, end, scope); err == nil {
		out["statusCodes"] = rows
	}
	if blocked, err := deps.traffic.SumBlockedRequests(r.Context(), start, end, scope); err == nil {
		out["blockedRequests"] = blocked
	}
	// Monthly quota meter: use blocked+country sum as a rough request stand-in when present.
	monthStart := time.Date(end.Year(), end.Month(), 1, 0, 0, 0, 0, time.UTC)
	if n, err := deps.traffic.SumIspRequests(r.Context(), monthStart, end, scope); err == nil {
		out["monthRequests"] = n
		out["monthQuota"] = int64(50_000_000) // panel placeholder quota
	}
	return out
}

type shieldBackupBlob struct {
	Settings store.ShieldSettings         `json:"settings"`
	Filters  []store.ShieldRequestFilter  `json:"filters"`
}

func buildShieldBackupPayload(r *http.Request, siteID int64, deps shieldCLIDeps) (string, error) {
	settings, err := deps.shield.Get(r.Context(), siteID)
	if err != nil {
		return "", err
	}
	filters, err := deps.filters.ListBySite(r.Context(), siteID)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(shieldBackupBlob{Settings: settings, Filters: filters})
	return string(raw), err
}

func restoreShieldBackup(r *http.Request, siteID, backupID int64, deps shieldCLIDeps) error {
	backup, err := deps.cli.GetBackup(r.Context(), siteID, backupID)
	if err != nil {
		return err
	}
	var blob shieldBackupBlob
	if err := json.Unmarshal([]byte(backup.Payload), &blob); err != nil {
		return fmt.Errorf("corrupt backup payload")
	}
	if _, err := deps.shield.Upsert(r.Context(), siteID, blob.Settings); err != nil {
		return err
	}
	// Replace filters: delete existing then recreate.
	existing, err := deps.filters.ListBySite(r.Context(), siteID)
	if err != nil {
		return err
	}
	for _, f := range existing {
		_ = deps.filters.Delete(r.Context(), siteID, f.ID)
	}
	for _, f := range blob.Filters {
		enabled := f.Enabled
		dry := f.DryRun
		_, _ = deps.filters.Create(r.Context(), siteID, store.ShieldRequestFilterInput{
			Name:        f.Name,
			Enabled:     &enabled,
			DryRun:      &dry,
			MatchField:  f.MatchField,
			MatchOp:     f.MatchOp,
			MatchValue:  f.MatchValue,
			Description: f.Description,
		})
	}
	return callL7UpdateShield(r.Context(), deps.servers, deps.sites, siteID, deps.l7Deps)
}

// shieldFeatureAllowed enforces Full vs Limited for mutating Protection APIs.
func shieldFeatureAllowed(settings store.ShieldSettings, feature string) bool {
	if settings.Tier != store.ShieldTierLimited {
		return true
	}
	switch feature {
	case "protection", "filters", "whitelist_only", "maintenance", "smart", "auto_ban", "asn", "nettype":
		return false
	default:
		return true
	}
}
