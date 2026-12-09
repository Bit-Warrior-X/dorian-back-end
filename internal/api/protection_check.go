package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"

	"vue-project-backend/internal/store"
)

type protectionCheckInput struct {
	Path           string            `json:"path"`
	Method         string            `json:"method"`
	IP             string            `json:"ip"`
	UserAgent      string            `json:"userAgent"`
	Referrer       string            `json:"referrer"`
	Origin         string            `json:"origin"`
	Cookie         string            `json:"cookie"`
	Country        string            `json:"country"` // ISO country code, e.g. CN
	Headers        map[string]string `json:"headers"`
	RequestCount   int               `json:"requestCount"`   // simulated requests from this client
	WindowSeconds  int               `json:"windowSeconds"`  // over this many seconds
	ResponseCode   string            `json:"responseCode"`   // simulated origin status for response-freq rules
}

type protectionMatch struct {
	Layer    string `json:"layer"`    // waf | shield
	Group    string `json:"group"`    // whitelist, blacklist, filter, trap, …
	ID       int64  `json:"id,omitempty"`
	Name     string `json:"name,omitempty"`
	Outcome  string `json:"outcome"` // allow | block | dry_run | conditional
	Behavior string `json:"behavior,omitempty"`
	Detail   string `json:"detail"`
	Pattern  string `json:"pattern,omitempty"`
}

type protectionLayerResult struct {
	Active   bool              `json:"active"`
	Verdict  string            `json:"verdict"` // allow | block | dry_run | conditional | off
	Label    string            `json:"label,omitempty"`
	Matches  []protectionMatch `json:"matches"`
}

type protectionCheckResult struct {
	Input   protectionCheckInput  `json:"input"`
	Verdict string                `json:"verdict"` // allow | block | dry_run | conditional
	Summary string                `json:"summary"`
	WAF     protectionLayerResult `json:"waf"`
	Shield  protectionLayerResult `json:"shield"`
	Notes   []string              `json:"notes"`
}

type protectionCheckDeps struct {
	sites         store.SiteStore
	wafWhitelist  store.WafWhitelistStore
	wafBlacklist  store.WafBlacklistStore
	wafGeo        store.WafGeoStore
	wafAntiCc     store.WafAntiCcStore
	wafAntiHeader store.WafAntiHeaderStore
	wafInterval   store.WafIntervalStore
	wafSecond     store.WafSecondStore
	wafResponse   store.WafResponseStore
	wafUserAgent  store.WafUserAgentStore
	shield        store.ShieldSettingsStore
	filters       store.ShieldRequestFilterStore
}

var defaultScanTrapPaths = []string{
	`/\.env`,
	`/\.git`,
	`/wp-login\.php`,
	`/wp-admin`,
	`/xmlrpc\.php`,
	`/vendor/phpunit`,
	`/phpmyadmin`,
	`/admin`,
	`/\.aws`,
	`/config\.php`,
}

func tryHandleProtectionCheck(
	w http.ResponseWriter,
	r *http.Request,
	deps protectionCheckDeps,
) bool {
	siteID, ok := parseIDWithSuffix(r.URL.Path, "/sites/", "/protection/check")
	if !ok {
		return false
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return true
	}
	var payload protectionCheckInput
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return true
	}
	result, err := runProtectionCheck(r.Context(), deps, siteID, payload)
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "site not found")
			return true
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return true
	}
	writeJSON(w, http.StatusOK, result)
	return true
}

func runProtectionCheck(ctx context.Context, deps protectionCheckDeps, siteID int64, in protectionCheckInput) (protectionCheckResult, error) {
	site, err := deps.sites.Get(ctx, siteID)
	if err != nil {
		return protectionCheckResult{}, err
	}

	in = normalizeProtectionInput(in)
	notes := make([]string, 0, 6)
	waf := evaluateWAFProtection(ctx, deps, site, in, &notes)
	shield := evaluateShieldProtection(ctx, deps, siteID, in, waf, &notes)

	verdict := combineProtectionVerdicts(waf.Verdict, shield.Verdict)
	return protectionCheckResult{
		Input:   in,
		Verdict: verdict,
		Summary: protectionSummary(verdict, waf, shield),
		WAF:     waf,
		Shield:  shield,
		Notes:   notes,
	}, nil
}

func normalizeProtectionInput(in protectionCheckInput) protectionCheckInput {
	path := normalizeCheckPath(in.Path)
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = "GET"
	}
	headers := map[string]string{}
	for k, v := range in.Headers {
		if strings.TrimSpace(k) == "" {
			continue
		}
		headers[http.CanonicalHeaderKey(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	setHeader := func(name, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		headers[http.CanonicalHeaderKey(name)] = value
	}
	ua := strings.TrimSpace(in.UserAgent)
	setHeader("User-Agent", ua)
	setHeader("Referer", in.Referrer)
	setHeader("Origin", in.Origin)
	setHeader("Cookie", in.Cookie)

	window := in.WindowSeconds
	if window < 0 {
		window = 0
	}
	count := in.RequestCount
	if count < 0 {
		count = 0
	}
	return protectionCheckInput{
		Path:          path,
		Method:        method,
		IP:            strings.TrimSpace(in.IP),
		UserAgent:     ua,
		Referrer:      strings.TrimSpace(in.Referrer),
		Origin:        strings.TrimSpace(in.Origin),
		Cookie:        strings.TrimSpace(in.Cookie),
		Country:       strings.ToUpper(strings.TrimSpace(in.Country)),
		Headers:       headers,
		RequestCount:  count,
		WindowSeconds: window,
		ResponseCode:  strings.TrimSpace(in.ResponseCode),
	}
}

func evaluateWAFProtection(
	ctx context.Context,
	deps protectionCheckDeps,
	site store.Site,
	in protectionCheckInput,
	notes *[]string,
) protectionLayerResult {
	path, method, ip, ua := in.Path, in.Method, in.IP, in.UserAgent
	out := protectionLayerResult{
		Active:  false,
		Verdict: "off",
		Matches: []protectionMatch{},
	}
	if site.WafID == nil || *site.WafID <= 0 {
		*notes = append(*notes, "WAF is off for this site — Security level is Off or no pack is assigned.")
		return out
	}
	wafRuleID := *site.WafID
	out.Active = true
	out.Label = site.WafName
	if out.Label == "" {
		out.Label = fmt.Sprintf("WAF #%d", wafRuleID)
	}

	whitelist, _ := deps.wafWhitelist.ListByWafRule(ctx, wafRuleID)
	blacklist, _ := deps.wafBlacklist.ListByWafRule(ctx, wafRuleID)
	geoRules, _ := deps.wafGeo.ListByWafRule(ctx, wafRuleID)
	antiCc, _ := deps.wafAntiCc.ListByWafRule(ctx, wafRuleID)
	antiHeader, _ := deps.wafAntiHeader.ListByWafRule(ctx, wafRuleID)
	interval, _ := deps.wafInterval.ListByWafRule(ctx, wafRuleID)
	second, _ := deps.wafSecond.ListByWafRule(ctx, wafRuleID)
	response, _ := deps.wafResponse.ListByWafRule(ctx, wafRuleID)
	userAgents, _ := deps.wafUserAgent.ListByWafRule(ctx, wafRuleID)

	whitelisted := false
	for _, rule := range whitelist {
		if !matchWafURL(rule.URL, path) || !matchWafMethod(rule.Method, method) {
			continue
		}
		ipHit, ipKnown := matchIPList(rule.IPs, ip)
		if ip != "" && ipKnown && !ipHit {
			continue
		}
		outcome := "allow"
		detail := "Whitelist match — trusted traffic can bypass other WAF checks on this URL."
		if ip == "" {
			outcome = "conditional"
			detail = "Whitelist URL/method match. Provide a client IP to see if that source is on the allow list."
			*notes = appendUniqueNote(*notes, "Some WAF whitelist rules match this URL; result depends on client IP.")
		} else if !ipKnown {
			outcome = "conditional"
			detail = "Whitelist URL/method match, but the IP list could not be parsed for a definitive check."
		} else {
			whitelisted = true
		}
		out.Matches = append(out.Matches, protectionMatch{
			Layer: "waf", Group: "whitelist", ID: rule.ID, Outcome: outcome,
			Detail: detail, Pattern: rule.URL, Name: rule.Description,
		})
	}
	if whitelisted {
		out.Verdict = "allow"
		return out
	}

	for _, rule := range blacklist {
		if !matchWafURL(rule.URL, path) || !matchWafMethod(rule.Method, method) {
			continue
		}
		ipHit, ipKnown := matchIPList(rule.IPs, ip)
		if ip != "" && ipKnown && !ipHit {
			continue
		}
		outcome := "block"
		detail := fmt.Sprintf("Blacklist match · behavior %s.", nonempty(rule.Behavior, "Deny"))
		if ip == "" {
			outcome = "conditional"
			detail = "Blacklist URL/method match. Provide a client IP to confirm the source is listed."
			*notes = appendUniqueNote(*notes, "Blacklist rules match this URL; blocking depends on client IP.")
		} else if !ipKnown {
			outcome = "conditional"
		}
		out.Matches = append(out.Matches, protectionMatch{
			Layer: "waf", Group: "blacklist", ID: rule.ID, Outcome: outcome,
			Behavior: rule.Behavior, Detail: detail, Pattern: rule.URL, Name: rule.Description,
		})
	}

	for _, rule := range geoRules {
		if !wafRuleEnabled(rule.Status) || !matchWafURL(rule.URL, path) {
			continue
		}
		if in.Country == "" {
			out.Matches = append(out.Matches, protectionMatch{
				Layer: "waf", Group: "geo", ID: rule.ID, Outcome: "conditional",
				Behavior: rule.Behavior, Pattern: rule.URL,
				Detail: fmt.Sprintf("GEO %s for countries [%s] covers this URL — set Country to test.", nonempty(rule.Operation, "Black"), rule.Country),
			})
			*notes = appendUniqueNote(*notes, "GEO rules cover this URL; set a country code (e.g. CN) to resolve allow/block.")
			continue
		}
		listed := countryInList(rule.Country, in.Country)
		op := strings.ToUpper(strings.TrimSpace(rule.Operation))
		blocked := false
		if op == "WHITE" {
			blocked = !listed
		} else {
			blocked = listed
		}
		if !blocked {
			continue
		}
		out.Matches = append(out.Matches, protectionMatch{
			Layer: "waf", Group: "geo", ID: rule.ID, Outcome: "block",
			Behavior: rule.Behavior, Pattern: rule.URL,
			Detail: fmt.Sprintf("GEO %s matched country %s (list: %s).", nonempty(rule.Operation, "Black"), in.Country, rule.Country),
		})
	}

	for _, rule := range userAgents {
		if !wafRuleEnabled(rule.Status) || !matchWafURL(rule.URL, path) {
			continue
		}
		if ua == "" {
			out.Matches = append(out.Matches, protectionMatch{
				Layer: "waf", Group: "user_agent", ID: rule.ID, Outcome: "conditional",
				Behavior: rule.Behavior, Pattern: rule.URL,
				Detail: fmt.Sprintf("User-Agent rule (%s %q) covers this URL — provide a User-Agent to test.", rule.Match, rule.UserAgent),
			})
			continue
		}
		if matchUserAgent(rule.Match, rule.UserAgent, ua) {
			out.Matches = append(out.Matches, protectionMatch{
				Layer: "waf", Group: "user_agent", ID: rule.ID, Outcome: "block",
				Behavior: rule.Behavior, Pattern: rule.URL,
				Detail: fmt.Sprintf("User-Agent %s %q matched.", rule.Match, rule.UserAgent),
			})
		}
	}

	for _, rule := range antiHeader {
		if !wafRuleEnabled(rule.Status) || !matchWafURL(rule.URL, path) {
			continue
		}
		headerName := strings.TrimSpace(rule.Header)
		if strings.EqualFold(headerName, "Customize") || headerName == "" {
			out.Matches = append(out.Matches, protectionMatch{
				Layer: "waf", Group: "anti_header", ID: rule.ID, Outcome: "conditional",
				Behavior: rule.Behavior, Pattern: rule.URL,
				Detail: "Custom header rule covers this URL — pass headers.{Name} in the test payload.",
			})
			continue
		}
		actual, ok := lookupHeader(in.Headers, headerName)
		if !ok {
			out.Matches = append(out.Matches, protectionMatch{
				Layer: "waf", Group: "anti_header", ID: rule.ID, Outcome: "conditional",
				Behavior: rule.Behavior, Pattern: rule.URL,
				Detail: fmt.Sprintf("Header rule on %s (%s) covers this URL — set that header to test.", headerName, rule.BlockMode),
			})
			continue
		}
		matched := headerValueMatches(rule.Value, actual)
		mode := strings.ToLower(strings.TrimSpace(rule.BlockMode))
		shouldBlock := (strings.Contains(mode, "not") && !matched) || (!strings.Contains(mode, "not") && matched)
		if !shouldBlock {
			continue
		}
		out.Matches = append(out.Matches, protectionMatch{
			Layer: "waf", Group: "anti_header", ID: rule.ID, Outcome: "block",
			Behavior: rule.Behavior, Pattern: rule.URL,
			Detail: fmt.Sprintf("Header %s %s value %q (got %q).", headerName, nonempty(rule.BlockMode, "If match"), rule.Value, actual),
		})
	}

	appendRate := func(m protectionMatch) {
		if m.Outcome == "allow" {
			return
		}
		out.Matches = append(out.Matches, m)
	}
	for _, rule := range antiCc {
		if !wafRuleEnabled(rule.Status) {
			continue
		}
		if rule.Method != "" && !matchWafMethod(rule.Method, method) {
			continue
		}
		if !matchWafURL(rule.URL, path) {
			continue
		}
		appendRate(rateLimitMatch("anti_cc", rule.ID, rule.URL, rule.Behavior,
			in.RequestCount, in.WindowSeconds, rule.Threshold, rule.Window, 0,
			fmt.Sprintf("Anti-CC threshold %d / %ds, action %s.", rule.Threshold, rule.Window, rule.Action)))
	}
	for _, rule := range interval {
		if !wafRuleEnabled(rule.Status) || !matchWafURL(rule.URL, path) {
			continue
		}
		appendRate(rateLimitMatch("interval_limit", rule.ID, rule.URL, rule.Behavior,
			in.RequestCount, in.WindowSeconds, rule.RequestCount, rule.TimeSeconds, 0,
			fmt.Sprintf("Interval limit %d requests / %ds.", rule.RequestCount, rule.TimeSeconds)))
	}
	for _, rule := range second {
		if !wafRuleEnabled(rule.Status) || !matchWafURL(rule.URL, path) {
			continue
		}
		appendRate(rateLimitMatch("second_limit", rule.ID, rule.URL, rule.Behavior,
			in.RequestCount, in.WindowSeconds, rule.RequestCount, 1, rule.Burst,
			fmt.Sprintf("Per-second limit %d req/s, burst %d.", rule.RequestCount, rule.Burst)))
	}
	for _, rule := range response {
		if !wafRuleEnabled(rule.Status) || !matchWafURL(rule.URL, path) {
			continue
		}
		if in.ResponseCode == "" {
			if in.RequestCount > 0 {
				out.Matches = append(out.Matches, protectionMatch{
					Layer: "waf", Group: "response_freq", ID: rule.ID, Outcome: "conditional",
					Behavior: rule.Behavior, Pattern: rule.URL,
					Detail: fmt.Sprintf("Response-frequency rule (code %s, %d in %ds) — set Response code to test.", rule.ResponseCode, rule.ResponseCount, rule.TimeSeconds),
				})
			}
			continue
		}
		if !responseCodeMatches(rule.ResponseCode, in.ResponseCode) {
			continue
		}
		appendRate(rateLimitMatch("response_freq", rule.ID, rule.URL, rule.Behavior,
			in.RequestCount, in.WindowSeconds, rule.ResponseCount, rule.TimeSeconds, 0,
			fmt.Sprintf("Response-frequency code %s, %d in %ds.", rule.ResponseCode, rule.ResponseCount, rule.TimeSeconds)))
	}

	out.Verdict = verdictFromMatches(out.Matches, "allow")
	if len(out.Matches) == 0 {
		out.Verdict = "allow"
	}
	return out
}

func evaluateShieldProtection(
	ctx context.Context,
	deps protectionCheckDeps,
	siteID int64,
	in protectionCheckInput,
	waf protectionLayerResult,
	notes *[]string,
) protectionLayerResult {
	path, ip := in.Path, in.IP
	out := protectionLayerResult{
		Active:  true,
		Verdict: "allow",
		Matches: []protectionMatch{},
	}
	settings, err := deps.shield.Get(ctx, siteID)
	if err != nil {
		*notes = appendUniqueNote(*notes, "Proxy Shield settings could not be loaded.")
		out.Active = false
		out.Verdict = "conditional"
		return out
	}

	onWhitelist := false
	for _, m := range waf.Matches {
		if m.Group == "whitelist" && m.Outcome == "allow" {
			onWhitelist = true
			break
		}
	}

	if settings.MaintenanceMode {
		outcome := "block"
		detail := "Maintenance mode is on — non-whitelist clients get 503."
		if onWhitelist {
			outcome = "allow"
			detail = "Maintenance mode is on, but this IP is on the WAF whitelist so it can pass."
		} else if ip == "" {
			outcome = "conditional"
			detail = "Maintenance mode is on — would block unless the client IP is whitelisted."
		}
		out.Matches = append(out.Matches, protectionMatch{
			Layer: "shield", Group: "maintenance", Outcome: outcome, Detail: detail,
		})
	}
	if settings.WhitelistOnly {
		outcome := "block"
		detail := "Whitelist-only gate is on — only listed IPs pass."
		if onWhitelist {
			outcome = "allow"
			detail = "Whitelist-only is on, and this IP is on the WAF whitelist."
		} else if ip == "" {
			outcome = "conditional"
			detail = "Whitelist-only is on — provide a client IP to see if it is allowed."
		}
		out.Matches = append(out.Matches, protectionMatch{
			Layer: "shield", Group: "whitelist_only", Outcome: outcome, Detail: detail,
		})
	}

	if settings.ScanTrapEnabled && matchScanTrap(path) {
		out.Matches = append(out.Matches, protectionMatch{
			Layer: "shield", Group: "trap", Outcome: "block", Pattern: path,
			Detail: fmt.Sprintf("Path matches a scanner trap — IP would be banned for about %d minutes.", settings.ScanTrapBanMin),
		})
	}

	// The API limit is part of the Xtream profile: the edge applies it only when
	// the Shield add-on is on, and only to Xtream API paths.
	if settings.Enabled && settings.APILimitPerIPMinute > 0 && in.RequestCount > 0 && xtreamAPIPathRE.MatchString(path) {
		window := in.WindowSeconds
		if window <= 0 {
			window = 60
		}
		// Scale the simulated count into a per-minute estimate.
		perMinute := float64(in.RequestCount) * 60.0 / float64(window)
		if perMinute >= float64(settings.APILimitPerIPMinute) {
			out.Matches = append(out.Matches, protectionMatch{
				Layer: "shield", Group: "api_limit", Outcome: "block",
				Detail: fmt.Sprintf("Simulated ~%.0f req/min exceeds API limit %d / IP / min.", perMinute, settings.APILimitPerIPMinute),
			})
		} else if in.RequestCount > 0 {
			*notes = appendUniqueNote(*notes, fmt.Sprintf("Shield API limit is %d / IP / min; simulated rate is under that.", settings.APILimitPerIPMinute))
		}
	}

	filters, _ := deps.filters.ListBySite(ctx, siteID)
	for _, filter := range filters {
		if !filter.Enabled {
			continue
		}
		matched, incomplete := matchShieldFilter(filter, in)
		if incomplete {
			out.Matches = append(out.Matches, protectionMatch{
				Layer: "shield", Group: "filter", ID: filter.ID, Name: filter.Name,
				Outcome: "conditional", Pattern: filter.MatchValue,
				Detail: fmt.Sprintf("Filter watches %s — provide that request field to test.", filter.MatchField),
			})
			continue
		}
		if !matched {
			continue
		}
		outcome := "block"
		detail := fmt.Sprintf("Request filter matched (%s %s %q).", filter.MatchField, filter.MatchOp, filter.MatchValue)
		if filter.DryRun {
			outcome = "dry_run"
			detail += " Dry-run — logged only, request still allowed."
		}
		out.Matches = append(out.Matches, protectionMatch{
			Layer: "shield", Group: "filter", ID: filter.ID, Name: filter.Name,
			Outcome: outcome, Pattern: filter.MatchValue, Detail: detail,
		})
	}

	if settings.AttackMode == "always" {
		*notes = appendUniqueNote(*notes, "Attack mode is Always — an IP that has not had a successful answer from this site yet may send 60 requests per 10 s; more are refused.")
	}

	out.Verdict = verdictFromMatches(out.Matches, "allow")
	return out
}

func matchShieldFilter(filter store.ShieldRequestFilter, in protectionCheckInput) (matched bool, incomplete bool) {
	field := strings.ToLower(strings.TrimSpace(filter.MatchField))
	switch field {
	case "path":
		return matchOp(filter.MatchOp, filter.MatchValue, in.Path), false
	case "method":
		return matchOp(filter.MatchOp, filter.MatchValue, in.Method), false
	case "query":
		if strings.Contains(in.Path, "?") {
			q := in.Path[strings.Index(in.Path, "?")+1:]
			return matchOp(filter.MatchOp, filter.MatchValue, q), false
		}
		return false, true
	case "user_agent":
		if in.UserAgent == "" {
			return false, true
		}
		return matchOp(filter.MatchOp, filter.MatchValue, in.UserAgent), false
	case "empty_ua":
		if in.UserAgent == "" {
			return false, true
		}
		return strings.EqualFold(strings.TrimSpace(in.UserAgent), "(empty)"), false
	case "referrer", "referer":
		if in.Referrer == "" {
			if v, ok := lookupHeader(in.Headers, "Referer"); ok && v != "" {
				return matchOp(filter.MatchOp, filter.MatchValue, v), false
			}
			return false, true
		}
		return matchOp(filter.MatchOp, filter.MatchValue, in.Referrer), false
	default:
		return false, true
	}
}

func rateLimitMatch(group string, id int64, url, behavior string, reqCount, windowSec, threshold, ruleWindow, burst int, baseDetail string) protectionMatch {
	if reqCount <= 0 {
		return protectionMatch{
			Layer: "waf", Group: group, ID: id, Outcome: "conditional",
			Behavior: behavior, Pattern: url,
			Detail: baseDetail + " Set Requests + Window to simulate a flood.",
		}
	}
	windowSec = maxInt(windowSec, 1)
	ruleWindow = maxInt(ruleWindow, 1)
	// Compare request density: simulated count scaled into the rule window.
	scaled := float64(reqCount) * float64(ruleWindow) / float64(windowSec)
	limit := float64(threshold + burst)
	if scaled >= limit && limit > 0 {
		return protectionMatch{
			Layer: "waf", Group: group, ID: id, Outcome: "block",
			Behavior: behavior, Pattern: url,
			Detail: fmt.Sprintf("%s Simulated %.0f in %ds exceeds limit %d.", baseDetail, scaled, ruleWindow, threshold+burst),
		}
	}
	return protectionMatch{
		Layer: "waf", Group: group, ID: id, Outcome: "allow",
		Behavior: behavior, Pattern: url,
		Detail: fmt.Sprintf("%s Simulated volume stays under the limit.", baseDetail),
	}
}

// countryISOByName maps WAF GEO UI country names (and common aliases) to ISO-3166 alpha-2.
// Protection packs seed full names ("Russia"); the test form sends ISO codes ("RU").
var countryISOByName = map[string]string{
	"AFGHANISTAN": "AF", "ALBANIA": "AL", "ALGERIA": "DZ", "ANDORRA": "AD", "ANGOLA": "AO",
	"ANTIGUA AND BARBUDA": "AG", "ARGENTINA": "AR", "ARMENIA": "AM", "AUSTRALIA": "AU", "AUSTRIA": "AT",
	"AZERBAIJAN": "AZ", "BAHAMAS": "BS", "BAHRAIN": "BH", "BANGLADESH": "BD", "BARBADOS": "BB",
	"BELARUS": "BY", "BELGIUM": "BE", "BELIZE": "BZ", "BENIN": "BJ", "BHUTAN": "BT",
	"BOLIVIA": "BO", "BOSNIA AND HERZEGOVINA": "BA", "BOTSWANA": "BW", "BRAZIL": "BR", "BRUNEI": "BN",
	"BULGARIA": "BG", "BURKINA FASO": "BF", "BURUNDI": "BI", "CABO VERDE": "CV", "CAMBODIA": "KH",
	"CAMEROON": "CM", "CANADA": "CA", "CENTRAL AFRICAN REPUBLIC": "CF", "CHAD": "TD", "CHILE": "CL",
	"CHINA": "CN", "COLOMBIA": "CO", "COMOROS": "KM", "CONGO": "CG", "COSTA RICA": "CR",
	"CROATIA": "HR", "CUBA": "CU", "CYPRUS": "CY", "CZECHIA": "CZ", "CZECH REPUBLIC": "CZ",
	"DENMARK": "DK", "DJIBOUTI": "DJ", "DOMINICA": "DM", "DOMINICAN REPUBLIC": "DO",
	"DEMOCRATIC REPUBLIC OF THE CONGO": "CD", "DR CONGO": "CD", "ECUADOR": "EC", "EGYPT": "EG",
	"EL SALVADOR": "SV", "EQUATORIAL GUINEA": "GQ", "ERITREA": "ER", "ESTONIA": "EE",
	"ESWATINI": "SZ", "ETHIOPIA": "ET", "FIJI": "FJ", "FINLAND": "FI", "FRANCE": "FR",
	"GABON": "GA", "GAMBIA": "GM", "GEORGIA": "GE", "GERMANY": "DE", "GHANA": "GH",
	"GREECE": "GR", "GRENADA": "GD", "GUATEMALA": "GT", "GUINEA": "GN", "GUINEA-BISSAU": "GW",
	"GUYANA": "GY", "HAITI": "HT", "HONDURAS": "HN", "HUNGARY": "HU", "ICELAND": "IS",
	"INDIA": "IN", "INDONESIA": "ID", "IRAN": "IR", "IRAQ": "IQ", "IRELAND": "IE",
	"ISRAEL": "IL", "ITALY": "IT", "JAMAICA": "JM", "JAPAN": "JP", "JORDAN": "JO",
	"KAZAKHSTAN": "KZ", "KENYA": "KE", "KIRIBATI": "KI", "KOSOVO": "XK", "KUWAIT": "KW",
	"KYRGYZSTAN": "KG", "LAOS": "LA", "LATVIA": "LV", "LEBANON": "LB", "LESOTHO": "LS",
	"LIBERIA": "LR", "LIBYA": "LY", "LIECHTENSTEIN": "LI", "LITHUANIA": "LT", "LUXEMBOURG": "LU",
	"MADAGASCAR": "MG", "MALAWI": "MW", "MALAYSIA": "MY", "MALDIVES": "MV", "MALI": "ML",
	"MALTA": "MT", "MARSHALL ISLANDS": "MH", "MAURITANIA": "MR", "MAURITIUS": "MU", "MEXICO": "MX",
	"MICRONESIA": "FM", "MOLDOVA": "MD", "MONACO": "MC", "MONGOLIA": "MN", "MONTENEGRO": "ME",
	"MOROCCO": "MA", "MOZAMBIQUE": "MZ", "MYANMAR": "MM", "NAMIBIA": "NA", "NAURU": "NR",
	"NEPAL": "NP", "NETHERLANDS": "NL", "NEW ZEALAND": "NZ", "NICARAGUA": "NI", "NIGER": "NE",
	"NIGERIA": "NG", "NORTH KOREA": "KP", "DPRK": "KP", "NORTH MACEDONIA": "MK", "NORWAY": "NO",
	"OMAN": "OM", "PAKISTAN": "PK", "PALAU": "PW", "PALESTINE": "PS", "PANAMA": "PA",
	"PAPUA NEW GUINEA": "PG", "PARAGUAY": "PY", "PERU": "PE", "PHILIPPINES": "PH", "POLAND": "PL",
	"PORTUGAL": "PT", "QATAR": "QA", "ROMANIA": "RO", "RUSSIA": "RU", "RWANDA": "RW",
	"SAINT KITTS AND NEVIS": "KN", "SAINT LUCIA": "LC", "SAINT VINCENT AND THE GRENADINES": "VC",
	"SAMOA": "WS", "SAN MARINO": "SM", "SAO TOME AND PRINCIPE": "ST", "SAUDI ARABIA": "SA",
	"SENEGAL": "SN", "SERBIA": "RS", "SEYCHELLES": "SC", "SIERRA LEONE": "SL", "SINGAPORE": "SG",
	"SLOVAKIA": "SK", "SLOVENIA": "SI", "SOLOMON ISLANDS": "SB", "SOMALIA": "SO",
	"SOUTH AFRICA": "ZA", "SOUTH KOREA": "KR", "SOUTH SUDAN": "SS", "SPAIN": "ES",
	"SRI LANKA": "LK", "SUDAN": "SD", "SURINAME": "SR", "SWEDEN": "SE", "SWITZERLAND": "CH",
	"SYRIA": "SY", "TAIWAN": "TW", "TAJIKISTAN": "TJ", "TANZANIA": "TZ", "THAILAND": "TH",
	"TIMOR-LESTE": "TL", "TOGO": "TG", "TONGA": "TO", "TRINIDAD AND TOBAGO": "TT",
	"TUNISIA": "TN", "TURKEY": "TR", "TURKMENISTAN": "TM", "TUVALU": "TV", "UGANDA": "UG",
	"UKRAINE": "UA", "UNITED ARAB EMIRATES": "AE", "UAE": "AE", "UNITED KINGDOM": "GB",
	"UK": "GB", "GREAT BRITAIN": "GB", "UNITED STATES": "US", "USA": "US", "URUGUAY": "UY",
	"UZBEKISTAN": "UZ", "VANUATU": "VU", "VATICAN CITY": "VA", "VENEZUELA": "VE",
	"VIETNAM": "VN", "YEMEN": "YE", "ZAMBIA": "ZM", "ZIMBABWE": "ZW",
}

func normalizeCountryToken(token string) string {
	token = strings.ToUpper(strings.TrimSpace(token))
	if token == "" {
		return ""
	}
	token = strings.Join(strings.Fields(strings.ReplaceAll(token, "_", " ")), " ")
	if len(token) == 2 {
		return token
	}
	if iso, ok := countryISOByName[token]; ok {
		return iso
	}
	return token
}

func countryInList(list, country string) bool {
	want := normalizeCountryToken(country)
	if want == "" {
		return false
	}
	for _, part := range strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == ';' || r == '|' || r == '\n' || r == '\r'
	}) {
		got := normalizeCountryToken(part)
		if got == "" {
			continue
		}
		if got == want {
			return true
		}
	}
	return false
}

func lookupHeader(headers map[string]string, name string) (string, bool) {
	if len(headers) == 0 {
		return "", false
	}
	want := http.CanonicalHeaderKey(name)
	if v, ok := headers[want]; ok {
		return v, true
	}
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}

func headerValueMatches(expected, actual string) bool {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return strings.TrimSpace(actual) == ""
	}
	if strings.EqualFold(expected, actual) {
		return true
	}
	return strings.Contains(strings.ToLower(actual), strings.ToLower(expected))
}

func responseCodeMatches(ruleCode, actual string) bool {
	ruleCode = strings.TrimSpace(strings.ToLower(ruleCode))
	actual = strings.TrimSpace(strings.ToLower(actual))
	if ruleCode == "" || actual == "" {
		return false
	}
	if ruleCode == actual {
		return true
	}
	// Expressions like "not 200"
	if strings.HasPrefix(ruleCode, "not ") {
		return actual != strings.TrimSpace(strings.TrimPrefix(ruleCode, "not "))
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func matchOp(op, expected, actual string) bool {
	op = strings.ToLower(strings.TrimSpace(op))
	switch op {
	case "equals":
		return strings.EqualFold(expected, actual)
	case "contains":
		return strings.Contains(strings.ToLower(actual), strings.ToLower(expected))
	case "empty":
		return strings.TrimSpace(actual) == ""
	case "regex":
		re, err := regexp.Compile(expected)
		if err != nil {
			return false
		}
		return re.MatchString(actual)
	default:
		return strings.EqualFold(expected, actual)
	}
}

// xtreamAPIPathRE mirrors API_PATH_RE in Athens' shield_xtream.lua.
var xtreamAPIPathRE = regexp.MustCompile(`(?:^|/)(player_api\.php|get\.php|panel_api\.php|portal\.php|server/load\.php)(?:$|\?)`)

func matchScanTrap(path string) bool {
	clean := path
	if i := strings.Index(clean, "?"); i >= 0 {
		clean = clean[:i]
	}
	for _, pattern := range defaultScanTrapPaths {
		re, err := regexp.Compile("(?i)^" + pattern + `(/|$|\?)`)
		if err != nil {
			continue
		}
		if re.MatchString(clean) {
			return true
		}
	}
	return false
}

func matchWafURL(pattern, path string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	pathOnly := path
	if i := strings.Index(pathOnly, "?"); i >= 0 {
		pathOnly = pathOnly[:i]
	}
	if pattern == "/*" || pattern == "*" || pattern == "/.*" {
		return true
	}
	if pattern == path || pattern == pathOnly {
		return true
	}
	// Trailing * wildcard (non-regex)
	if strings.HasSuffix(pattern, "*") && !strings.ContainsAny(pattern[:len(pattern)-1], `\.[]()+?{}^$|`) {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(pathOnly, prefix) || strings.HasPrefix(path, prefix)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return false
	}
	return re.MatchString(pathOnly) || re.MatchString(path)
}

func matchWafMethod(ruleMethods, method string) bool {
	ruleMethods = strings.TrimSpace(ruleMethods)
	if ruleMethods == "" || ruleMethods == "*" {
		return true
	}
	method = strings.ToUpper(method)
	for _, part := range strings.FieldsFunc(ruleMethods, func(r rune) bool {
		return r == ',' || r == '|' || r == '/' || r == ' '
	}) {
		if strings.EqualFold(strings.TrimSpace(part), method) {
			return true
		}
	}
	return false
}

func matchIPList(list, ip string) (hit bool, known bool) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false, false
	}
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false, false
	}
	known = true
	entries := strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';' || r == ' '
	})
	if len(entries) == 0 {
		return false, true
	}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if entry == "0.0.0.0/0" || entry == "::/0" {
			return true, true
		}
		if strings.Contains(entry, "/") {
			_, network, err := net.ParseCIDR(entry)
			if err != nil {
				continue
			}
			if network.Contains(parsedIP) {
				return true, true
			}
			continue
		}
		if other := net.ParseIP(entry); other != nil && other.Equal(parsedIP) {
			return true, true
		}
	}
	return false, true
}

func matchUserAgent(mode, expected, actual string) bool {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "contains":
		return strings.Contains(strings.ToLower(actual), strings.ToLower(expected))
	case "regex":
		re, err := regexp.Compile(expected)
		if err != nil {
			return false
		}
		return re.MatchString(actual)
	default: // Equals
		return expected == actual
	}
}

func wafRuleEnabled(status string) bool {
	s := strings.TrimSpace(strings.ToUpper(status))
	if s == "" {
		return true
	}
	return s == "ENABLE" || s == "ENABLED" || s == "YES" || s == "ON" || s == "1" || s == "TRUE"
}

func normalizeCheckPath(raw string) string {
	path := strings.TrimSpace(raw)
	if path == "" {
		return "/"
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		if uStart := strings.Index(path, "://"); uStart >= 0 {
			rest := path[uStart+3:]
			if slash := strings.Index(rest, "/"); slash >= 0 {
				path = rest[slash:]
			} else {
				path = "/"
			}
		}
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}

func verdictFromMatches(matches []protectionMatch, fallback string) string {
	hasBlock := false
	hasDry := false
	hasCond := false
	hasAllow := false
	for _, m := range matches {
		switch m.Outcome {
		case "block":
			hasBlock = true
		case "dry_run":
			hasDry = true
		case "conditional":
			hasCond = true
		case "allow":
			hasAllow = true
		}
	}
	if hasBlock {
		return "block"
	}
	if hasDry && !hasCond {
		return "dry_run"
	}
	if hasCond {
		return "conditional"
	}
	if hasAllow || hasDry {
		if hasDry {
			return "dry_run"
		}
		return "allow"
	}
	return fallback
}

func combineProtectionVerdicts(waf, shield string) string {
	rank := map[string]int{"allow": 0, "off": 0, "dry_run": 1, "conditional": 2, "block": 3}
	if rank[shield] >= rank[waf] {
		if shield == "off" {
			return waf
		}
		return shield
	}
	if waf == "off" {
		return shield
	}
	return waf
}

func protectionSummary(verdict string, waf, shield protectionLayerResult) string {
	switch verdict {
	case "block":
		return "This request would be blocked by the current protection."
	case "dry_run":
		return "A Shield filter would match in dry-run (logged, still allowed). No enforced block predicted."
	case "conditional":
		return "Matching rules exist, but the final allow/block depends on IP, headers, or traffic rate."
	default:
		if !waf.Active && shield.Verdict == "allow" {
			return "No enforced block predicted. WAF is off; Proxy Shield has no URL-based refuse for this request."
		}
		return "No enforced block predicted for this request with the current protection."
	}
}

func appendUniqueNote(notes []string, note string) []string {
	for _, existing := range notes {
		if existing == note {
			return notes
		}
	}
	return append(notes, note)
}

func nonempty(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
