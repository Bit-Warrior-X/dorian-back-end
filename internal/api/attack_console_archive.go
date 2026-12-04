package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"vue-project-backend/internal/remotesvc"
	"vue-project-backend/internal/store"
)

type attackArchiveLine struct {
	Time string `json:"time,omitempty"`
	Text string `json:"text"`
}

// Full log sources, best first.
const (
	attackLogSourceArchive = "archive" // Sparta per-attack archive file
	attackLogSourceEdge    = "edge"    // edge hourly logs sliced to the attack window
	attackLogSourcePanel   = "panel"   // events recorded by the panel
)

type attackArchiveResponse struct {
	ReqID    string              `json:"reqId"`
	ServerID int64               `json:"serverId,omitempty"`
	Layer    string              `json:"layer,omitempty"`
	Source   string              `json:"source,omitempty"`
	Notice   string              `json:"notice,omitempty"`
	File     string              `json:"file,omitempty"`
	FileName string              `json:"fileName,omitempty"`
	Total    int                 `json:"total"`
	Offset   int                 `json:"offset"`
	Limit    int                 `json:"limit"`
	Next     int                 `json:"next"`
	HasMore  bool                `json:"hasMore"`
	Lines    []attackArchiveLine `json:"lines"`
	Error    string              `json:"error,omitempty"`
}

const (
	spartaArchivePageDefault = 200
	spartaArchivePageMax     = 500
	attackLogWindowPad       = 15 * time.Second
)

// attackLogTarget is everything the Full log handlers need about one attack.
type attackLogTarget struct {
	period   store.SecurityEventPeriod
	incident *store.L7AttackIncident
	serverID int64
	isL7     bool
	start    time.Time
	end      time.Time
}

func loadAttackLogTarget(w http.ResponseWriter, r *http.Request, securityEvents store.SecurityEventStore, l7Attacks store.L7AttackStore) (attackLogTarget, bool) {
	reqID := strings.TrimSpace(r.URL.Query().Get("reqId"))
	if reqID == "" {
		writeError(w, http.StatusBadRequest, "reqId is required")
		return attackLogTarget{}, false
	}
	period, err := securityEvents.GetPeriod(r.Context(), reqID)
	if err != nil {
		if store.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "attack not found")
			return attackLogTarget{}, false
		}
		writeError(w, http.StatusInternalServerError, "failed to load attack")
		return attackLogTarget{}, false
	}
	target := attackLogTarget{period: period, isL7: strings.EqualFold(period.Layer, "L7")}
	if period.ServerID != nil {
		target.serverID = *period.ServerID
	}
	if target.serverID > 0 && !viewerScopeFromContext(r.Context()).canSeeServer(target.serverID) {
		writeError(w, http.StatusNotFound, "attack not found")
		return attackLogTarget{}, false
	}
	if target.isL7 && l7Attacks != nil {
		if rec, err := l7Attacks.Get(r.Context(), reqID); err == nil {
			inc := rec.Incident
			normalizeL7IncidentClocks(&inc)
			target.incident = &inc
			applyL7IncidentTimes(&target.period, target.incident)
		}
	}
	target.start, target.end = attackLogWindow(target.period)
	return target, true
}

// attackLogWindow is the attack span padded on both sides; ongoing attacks run to now.
func attackLogWindow(period store.SecurityEventPeriod) (time.Time, time.Time) {
	now := time.Now().UTC()
	start, ok := parseConsoleTime(period.StartedAt)
	if !ok {
		if decoded, okID := store.ReqIDStartTime(period.ReqID); okID {
			start = decoded
		} else {
			start = now.Add(-time.Hour)
		}
	}
	end, ok := parseConsoleTime(period.EndedAt)
	if !ok || strings.EqualFold(period.Status, "ongoing") || end.Before(start) {
		end = now
	}
	return start.Add(-attackLogWindowPad), end.Add(attackLogWindowPad)
}

func attackLogPaging(r *http.Request) (offset, limit int, skipTotal bool) {
	offset, _ = strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("offset")))
	if offset < 0 {
		offset = 0
	}
	limit, _ = strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("limit")))
	if limit <= 0 {
		limit = spartaArchivePageDefault
	}
	if limit > spartaArchivePageMax {
		limit = spartaArchivePageMax
	}
	raw := strings.TrimSpace(r.URL.Query().Get("skipTotal"))
	skipTotal = raw == "1" || strings.EqualFold(raw, "true")
	return offset, limit, skipTotal
}

func attackConsoleArchiveHandler(securityEvents store.SecurityEventStore, servers store.ServerStore, l7Attacks store.L7AttackStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		offset, limit, skipTotal := attackLogPaging(r)
		target, ok := loadAttackLogTarget(w, r, securityEvents, l7Attacks)
		if !ok {
			return
		}
		reqID := target.period.ReqID
		base := attackArchiveResponse{
			ReqID:    reqID,
			ServerID: target.serverID,
			Layer:    target.period.Layer,
			Offset:   offset,
			Limit:    limit,
			Lines:    []attackArchiveLine{},
		}

		edgeNotice := ""
		if target.serverID <= 0 {
			edgeNotice = "No edge is linked to this attack, so only panel-recorded events are available."
		} else if view, err := loadServerView(r.Context(), servers, target.serverID); err != nil {
			edgeNotice = "The edge is unreachable right now, so only panel-recorded events are shown."
		} else {
			sshTarget := sshTargetFromView(view)
			if !target.isL7 {
				logCtx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
				page, err := remotesvc.ReadSpartaAttackArchivePage(logCtx, sshTarget, reqID, offset, limit, skipTotal)
				cancel()
				if err == nil && strings.TrimSpace(page.File) != "" {
					periodStart, _ := parseConsoleTime(target.period.StartedAt)
					lines := toArchiveFullLogLines(page.Lines, page.EdgeStart, periodStart)
					resp := base
					resp.Source = attackLogSourceArchive
					resp.File = page.File
					resp.FileName = path.Base(page.File)
					resp.Total = page.Total
					resp.Next = offset + len(lines)
					resp.HasMore = page.HasMore
					if page.Total > 0 {
						resp.HasMore = resp.Next < page.Total
					}
					resp.Lines = lines
					writeJSON(w, http.StatusOK, resp)
					return
				}
			}

			kind := remotesvc.EdgeWindowLogSparta
			if target.isL7 {
				kind = remotesvc.EdgeWindowLogAthens
			}
			logCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			page, err := remotesvc.ReadEdgeWindowLogPage(logCtx, sshTarget, kind, target.start, target.end, offset, limit, skipTotal)
			cancel()
			if err == nil && len(page.Files) > 0 && (page.Total > 0 || len(page.Lines) > 0 || offset > 0) {
				resp := base
				resp.Source = attackLogSourceEdge
				resp.FileName = page.FileLabel()
				resp.Total = page.Total
				resp.Lines = toWindowFullLogLines(kind, page.Lines)
				resp.Next = offset + len(page.Lines)
				resp.HasMore = page.HasMore
				resp.Notice = edgeWindowNotice(target.isL7)
				writeJSON(w, http.StatusOK, resp)
				return
			}
			if err != nil {
				edgeNotice = "The edge logs could not be read right now, so only panel-recorded events are shown."
			} else {
				edgeNotice = "The edge no longer keeps log files for this attack (they were rotated), so this is the timeline the panel recorded."
			}
		}

		lines := buildPanelAttackLog(target)
		resp := base
		resp.Source = attackLogSourcePanel
		resp.Notice = edgeNotice
		resp.FileName = fmt.Sprintf("attack-%s-timeline.log", reqID)
		resp.Total = len(lines)
		if offset < len(lines) {
			endIdx := offset + limit
			if endIdx > len(lines) {
				endIdx = len(lines)
			}
			resp.Lines = lines[offset:endIdx]
		}
		resp.Next = offset + len(resp.Lines)
		resp.HasMore = resp.Next < len(lines)
		writeJSON(w, http.StatusOK, resp)
	}
}

func attackConsoleArchiveDownloadHandler(securityEvents store.SecurityEventStore, servers store.ServerStore, l7Attacks store.L7AttackStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		target, ok := loadAttackLogTarget(w, r, securityEvents, l7Attacks)
		if !ok {
			return
		}
		reqID := target.period.ReqID

		if target.serverID > 0 {
			if view, err := loadServerView(r.Context(), servers, target.serverID); err == nil {
				sshTarget := sshTargetFromView(view)
				if !target.isL7 {
					resolveCtx, cancelResolve := context.WithTimeout(r.Context(), 15*time.Second)
					info, resolveErr := remotesvc.ResolveSpartaAttackArchive(resolveCtx, sshTarget, reqID)
					cancelResolve()
					if resolveErr == nil && strings.TrimSpace(info.Path) != "" {
						name := info.Name
						if name == "" {
							name = fmt.Sprintf("sparta-attack-%s.log", reqID)
						}
						writeAttackLogHeaders(w, name, info.Size)
						streamCtx, cancelStream := context.WithTimeout(r.Context(), 10*time.Minute)
						defer cancelStream()
						// Headers may already be flushed; nothing useful left to write as JSON.
						_ = remotesvc.StreamSpartaAttackArchive(streamCtx, sshTarget, info.Path, w)
						return
					}
				}

				kind := remotesvc.EdgeWindowLogSparta
				name := fmt.Sprintf("sparta-attack-%s-window.log", reqID)
				if target.isL7 {
					kind = remotesvc.EdgeWindowLogAthens
					name = fmt.Sprintf("athens-attack-%s-access.ndjson", reqID)
				}
				var buf bytes.Buffer
				streamCtx, cancelStream := context.WithTimeout(r.Context(), 5*time.Minute)
				err := remotesvc.StreamEdgeWindowLog(streamCtx, sshTarget, kind, target.start, target.end, &buf)
				cancelStream()
				if err == nil && buf.Len() > 0 {
					writeAttackLogHeaders(w, name, int64(buf.Len()))
					_, _ = w.Write(buf.Bytes())
					return
				}
			}
		}

		var buf bytes.Buffer
		for _, line := range buildPanelAttackLog(target) {
			if line.Time != "" {
				buf.WriteString(line.Time)
				buf.WriteByte('\t')
			}
			buf.WriteString(line.Text)
			buf.WriteByte('\n')
		}
		writeAttackLogHeaders(w, fmt.Sprintf("attack-%s-timeline.log", reqID), int64(buf.Len()))
		_, _ = w.Write(buf.Bytes())
	}
}

func loadServerView(ctx context.Context, servers store.ServerStore, serverID int64) (store.ServerView, error) {
	viewCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return servers.GetView(viewCtx, serverID)
}

func writeAttackLogHeaders(w http.ResponseWriter, name string, size int64) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(name, `"`, "")))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.WriteHeader(http.StatusOK)
}

func edgeWindowNotice(isL7 bool) string {
	if isL7 {
		return "Edge access log for the attack window (L7 attacks have no firewall archive)."
	}
	return "The per-attack archive was rotated on the edge; showing the firewall log for the attack window instead."
}

func toArchiveFullLogLines(lines []remotesvc.JournalLine, edgeStart, periodStart time.Time) []attackArchiveLine {
	var offset time.Duration
	haveOffset := false
	if !edgeStart.IsZero() && !periodStart.IsZero() {
		offset = periodStart.Sub(edgeStart).Round(time.Minute)
		haveOffset = true
	}
	out := make([]attackArchiveLine, 0, len(lines))
	for _, line := range lines {
		text := line.Message
		at := line.Time
		if match := spartaStamp.FindStringSubmatch(strings.TrimSpace(text)); match != nil {
			if wall, err := time.ParseInLocation("2006-01-02 15:04:05", strings.Replace(match[1], "T", " ", 1), time.UTC); err == nil {
				if haveOffset {
					at = wall.Add(offset)
				} else if !line.Time.IsZero() {
					at = alignEdgeLocalTime(wall, line.Time)
				} else {
					at = alignEdgeLocalTime(wall, time.Now().UTC())
				}
			}
			// Keep the stamp in the text for the full-log viewer.
		} else if haveOffset && !at.IsZero() {
			at = at.Add(offset)
		}
		item := attackArchiveLine{Text: text}
		if !at.IsZero() {
			item.Time = at.UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return out
}

// toWindowFullLogLines keeps Sparta lines verbatim and renders Athens access
// records as one readable request line each.
func toWindowFullLogLines(kind remotesvc.EdgeWindowLogKind, lines []remotesvc.JournalLine) []attackArchiveLine {
	out := make([]attackArchiveLine, 0, len(lines))
	for _, line := range lines {
		item := attackArchiveLine{Text: line.Message}
		if kind == remotesvc.EdgeWindowLogAthens {
			item.Text = formatAccessLogLine(line.Message)
		}
		if !line.Time.IsZero() {
			item.Time = line.Time.UTC().Format(time.RFC3339)
		}
		out = append(out, item)
	}
	return out
}

func formatAccessLogLine(raw string) string {
	var rec map[string]any
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return raw
	}
	field := func(key string) string {
		if v, ok := rec[key]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	}
	var b strings.Builder
	level := "INFO "
	if field("blocked") == "1" {
		level = "ALERT"
	}
	b.WriteString(level)
	b.WriteString("  ")
	b.WriteString(field("client_ip"))
	if cc := field("country_iso"); cc != "" {
		b.WriteString(" (" + cc + ")")
	}
	b.WriteString("  " + field("method") + " ")
	if scheme, host := field("scheme"), field("host"); host != "" {
		if scheme != "" {
			b.WriteString(scheme + "://")
		}
		b.WriteString(host)
	}
	b.WriteString(field("uri"))
	if proto := field("protocol"); proto != "" {
		b.WriteString(" " + proto)
	}
	b.WriteString("  → " + field("status"))
	if field("blocked") == "1" {
		rule := field("rule_type")
		if rule == "" {
			rule = "blocked"
		}
		b.WriteString("  blocked:" + rule)
	}
	if rt := field("request_time"); rt != "" {
		b.WriteString("  " + rt + "s")
	}
	if ua := field("user_agent"); ua != "" {
		b.WriteString("  UA: " + ua)
	}
	return b.String()
}

// buildPanelAttackLog renders what the panel itself recorded for the attack:
// a header, every security event, and (L7) the incident timeline and top IPs.
func buildPanelAttackLog(target attackLogTarget) []attackArchiveLine {
	period := target.period
	lines := []attackArchiveLine{}
	meta := func(format string, args ...any) {
		lines = append(lines, attackArchiveLine{Text: "# " + fmt.Sprintf(format, args...)})
	}
	stamp := func(at time.Time) string {
		if at.IsZero() {
			return ""
		}
		return at.UTC().Format(time.RFC3339)
	}

	layer := period.Layer
	if layer == "" {
		layer = "L4"
	}
	meta("Attack %s · %s · %s", period.ReqID, layer, period.Title)
	if period.ServerName != "" {
		meta("Edge     : %s", period.ServerName)
	}
	start, okStart := parseConsoleTime(period.StartedAt)
	end, okEnd := parseConsoleTime(period.EndedAt)
	if okStart {
		meta("Started  : %s", start.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	if okEnd && !strings.EqualFold(period.Status, "ongoing") {
		meta("Ended    : %s", end.UTC().Format("2006-01-02 15:04:05 UTC"))
		if okStart && !end.Before(start) {
			meta("Duration : %s", end.Sub(start).Round(time.Second))
		}
	} else {
		meta("Status   : ongoing")
	}
	if period.IPCount > 0 {
		meta("Sources  : %d", period.IPCount)
	}
	if len(period.BlockedIPs) > 0 {
		meta("Blocked  : %s", strings.Join(period.BlockedIPs, ", "))
	}
	if len(period.Vectors) > 0 {
		parts := make([]string, 0, len(period.Vectors))
		for _, v := range period.Vectors {
			parts = append(parts, v.Type)
		}
		meta("Vectors  : %s", strings.Join(parts, ", "))
	}
	meta("Source   : panel-recorded events")

	events := append([]store.SecurityEvent(nil), period.Events...)
	sort.SliceStable(events, func(i, j int) bool { return events[i].CreatedAt < events[j].CreatedAt })
	for _, event := range events {
		at, _ := parseConsoleTime(event.CreatedAt)
		level := "INFO  "
		switch {
		case strings.HasPrefix(strings.ToLower(event.Data), "attack_"):
			level = "ALERT "
		case strings.EqualFold(event.Command, "report_protection"):
			level = "NOTICE"
		case strings.EqualFold(event.Command, "report_block_ip"):
			level = "CRITIC"
		}
		text := event.Description
		if text == "" {
			text = event.Title
		}
		lines = append(lines, attackArchiveLine{Time: stamp(at), Text: fmt.Sprintf("%s  %s", level, text)})
	}

	if inc := target.incident; inc != nil {
		if len(inc.Timeline) > 0 {
			meta("L7 timeline (10 s buckets): requests / blocked / passed / 5xx")
			for _, bucket := range inc.Timeline {
				t := int64FromAny(bucket["t"])
				if t <= 0 {
					continue
				}
				lines = append(lines, attackArchiveLine{
					Time: stamp(time.Unix(t, 0)),
					Text: fmt.Sprintf("REQUESTS: %d BLOCKED: %d PASSED: %d 5XX: %d",
						int64FromAny(bucket["requests"]), int64FromAny(bucket["blocked"]),
						int64FromAny(bucket["passed"]), int64FromAny(bucket["errors_5xx"])),
				})
			}
		}
		if len(inc.TopIPs) > 0 {
			meta("Top clients")
			for _, ip := range inc.TopIPs {
				lines = append(lines, attackArchiveLine{Text: fmt.Sprintf("INFO    %v  requests=%d blocked=%d passed=%d",
					ip["ip"], int64FromAny(ip["requests"]), int64FromAny(ip["blocked"]), int64FromAny(ip["passed"]))})
			}
		}
	}
	return lines
}
