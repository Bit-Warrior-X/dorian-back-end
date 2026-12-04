package remotesvc

import (
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// EdgeWindowLogKind selects which retained edge log is sliced by time window.
type EdgeWindowLogKind string

const (
	// EdgeWindowLogSparta slices Sparta hourly logs (sparta-YYYYMMDD-HH.log).
	EdgeWindowLogSparta EdgeWindowLogKind = "sparta"
	// EdgeWindowLogAthens slices Athens hourly access logs (access-YYYY-MM-DDTHH.ndjson).
	EdgeWindowLogAthens EdgeWindowLogKind = "athens"

	edgeWindowMaxSpan = 6 * time.Hour
)

var (
	edgeWindowTZLine    = regexp.MustCompile(`^WINDOW_TZ\s+([+-]\d{4})\s*$`)
	edgeWindowTotalLine = regexp.MustCompile(`^WINDOW_TOTAL\s+(\d+)\s*$`)
	edgeWindowMsec      = regexp.MustCompile(`"msec":"(\d+)(?:\.(\d{1,3}))?`)
)

// EdgeWindowLogPage is one page of log lines that fall inside [start, end].
type EdgeWindowLogPage struct {
	Files   []string
	Total   int
	Offset  int
	Limit   int
	HasMore bool
	Lines   []JournalLine
}

// FileLabel is a short display name for the hourly files the page came from.
func (page EdgeWindowLogPage) FileLabel() string {
	if len(page.Files) == 0 {
		return ""
	}
	first := path.Base(page.Files[0])
	if len(page.Files) == 1 {
		return first
	}
	return fmt.Sprintf("%s … %s", first, path.Base(page.Files[len(page.Files)-1]))
}

// ReadEdgeWindowLogPage pages the lines of the retained hourly log (Sparta or
// Athens) whose timestamps fall inside [start, end]. Missing files yield an
// empty page without error.
func ReadEdgeWindowLogPage(ctx context.Context, target SSHTarget, kind EdgeWindowLogKind, start, end time.Time, offset, limit int, skipTotal bool) (EdgeWindowLogPage, error) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	filter, err := edgeWindowFilterScript(kind, start, end)
	if err != nil {
		return EdgeWindowLogPage{}, err
	}
	client, err := dialSSH(ctx, target)
	if err != nil {
		return EdgeWindowLogPage{}, err
	}
	defer client.Close()

	totalFlag := "1"
	if skipTotal {
		totalFlag = "0"
	}
	script := filter +
		`echo "WINDOW_TZ $(date +%z)"; ` +
		`echo "WINDOW_FILES$files"; ` +
		`[ -n "$files" ] || exit 0; ` +
		fmt.Sprintf(`if [ %s = 1 ]; then echo "WINDOW_TOTAL $(window_lines | wc -l)"; fi; `, totalFlag) +
		fmt.Sprintf(`window_lines | sed -n "%d,%dp" | sed "s/^/| /"`, offset+1, offset+limit)

	out, err := runRemoteScript(client, "timeout 25 sh -c "+shSingleQuote(script))
	body := string(out)
	if err != nil && strings.TrimSpace(body) == "" {
		return EdgeWindowLogPage{}, err
	}
	return parseEdgeWindowLogPage(kind, body, offset, limit), nil
}

// StreamEdgeWindowLog writes every line of the window slice to w.
func StreamEdgeWindowLog(ctx context.Context, target SSHTarget, kind EdgeWindowLogKind, start, end time.Time, w io.Writer) error {
	filter, err := edgeWindowFilterScript(kind, start, end)
	if err != nil {
		return err
	}
	client, err := dialSSH(ctx, target)
	if err != nil {
		return err
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("ssh session: %w", err)
	}
	defer session.Close()
	stdout, err := session.StdoutPipe()
	if err != nil {
		return fmt.Errorf("ssh stdout: %w", err)
	}
	script := filter + `[ -n "$files" ] || exit 0; window_lines`
	if err := session.Start("timeout 900 sh -c " + shSingleQuote(script)); err != nil {
		return fmt.Errorf("ssh start: %w", err)
	}
	if _, err := io.Copy(w, stdout); err != nil {
		_ = session.Wait()
		return err
	}
	return session.Wait()
}

// edgeWindowFilterScript defines $files (hourly files overlapping the window, in
// edge local hours) and a window_lines shell function printing matching lines.
func edgeWindowFilterScript(kind EdgeWindowLogKind, start, end time.Time) (string, error) {
	if start.IsZero() || end.IsZero() {
		return "", fmt.Errorf("window start and end are required")
	}
	if end.Before(start) {
		start, end = end, start
	}
	if end.Sub(start) > edgeWindowMaxSpan {
		end = start.Add(edgeWindowMaxSpan)
	}
	s, e := start.Unix(), end.Unix()

	var pickDir, nameFmt, filter string
	switch kind {
	case EdgeWindowLogSparta:
		pickDir = shPickDir("D", spartaHourlyLogDir, spartaHourlyLogDirLegacy)
		nameFmt = `sparta-$(date -d "@$t" +%Y%m%d-%H).log`
		filter = `lo="[$(date -d "@$S" "+%Y-%m-%d %H:%M:%S")]"; hi="[$(date -d "@$E" "+%Y-%m-%d %H:%M:%S")]"; ` +
			`window_lines() { awk -v lo="$lo" -v hi="$hi" "{ s = substr(\$0, 1, 21) } s >= lo && s <= hi" $files; }; `
	case EdgeWindowLogAthens:
		pickDir = shPickDir("D", athensAccessLogDir, athensAccessLogDirLegacy)
		nameFmt = `access-$(date -d "@$t" +%Y-%m-%dT%H).ndjson`
		filter = `window_lines() { awk -v lo="$S" -v hi="$((E + 1))" ` +
			`"match(\$0, /\"msec\":\"[0-9.]+/) { t = substr(\$0, RSTART + 8, RLENGTH - 8) + 0; if (t >= lo && t < hi) print }" $files; }; `
	default:
		return "", fmt.Errorf("unknown window log kind %q", kind)
	}
	// Step every 30 minutes so half-hour time zones still hit each local hour file.
	return fmt.Sprintf(`S=%d; E=%d; `, s, e) + pickDir + `files=""; t=$((S - S % 1800)); ` +
		`while [ "$t" -le "$E" ]; do ` +
		`n="$D/` + nameFmt + `"; ` +
		`if [ -f "$n" ]; then case " $files " in *" $n "*) ;; *) files="$files $n" ;; esac; fi; ` +
		`t=$((t + 1800)); done; ` +
		filter, nil
}

func parseEdgeWindowLogPage(kind EdgeWindowLogKind, raw string, offset, limit int) EdgeWindowLogPage {
	page := EdgeWindowLogPage{Offset: offset, Limit: limit, Lines: make([]JournalLine, 0, limit)}
	loc := time.UTC
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if body, ok := strings.CutPrefix(line, "| "); ok {
			page.Lines = append(page.Lines, JournalLine{Time: edgeWindowLineTime(kind, body, loc), Message: body})
			continue
		}
		meta := strings.TrimSpace(line)
		if match := edgeWindowTZLine.FindStringSubmatch(meta); match != nil {
			loc = fixedZoneFromOffset(match[1])
			continue
		}
		if match := edgeWindowTotalLine.FindStringSubmatch(meta); match != nil {
			page.Total, _ = strconv.Atoi(match[1])
			continue
		}
		if rest, ok := strings.CutPrefix(meta, "WINDOW_FILES"); ok {
			page.Files = strings.Fields(rest)
		}
	}
	if page.Total > 0 {
		page.HasMore = offset+len(page.Lines) < page.Total
	} else {
		page.HasMore = len(page.Lines) >= limit
	}
	return page
}

func edgeWindowLineTime(kind EdgeWindowLogKind, body string, loc *time.Location) time.Time {
	switch kind {
	case EdgeWindowLogAthens:
		match := edgeWindowMsec.FindStringSubmatch(body)
		if match == nil {
			return time.Time{}
		}
		secs, err := strconv.ParseInt(match[1], 10, 64)
		if err != nil {
			return time.Time{}
		}
		millis := int64(0)
		if match[2] != "" {
			frac := (match[2] + "00")[:3]
			millis, _ = strconv.ParseInt(frac, 10, 64)
		}
		return time.Unix(secs, millis*int64(time.Millisecond)).UTC()
	default:
		match := spartaArchiveStamp.FindStringSubmatch(body)
		if match == nil {
			return time.Time{}
		}
		wall, err := time.ParseInLocation("2006-01-02 15:04:05", strings.Replace(match[1], "T", " ", 1), loc)
		if err != nil {
			return time.Time{}
		}
		return wall.UTC()
	}
}

// fixedZoneFromOffset turns a `date +%z` value (e.g. +0100) into a location.
func fixedZoneFromOffset(raw string) *time.Location {
	if len(raw) != 5 {
		return time.UTC
	}
	hours, errH := strconv.Atoi(raw[1:3])
	mins, errM := strconv.Atoi(raw[3:5])
	if errH != nil || errM != nil {
		return time.UTC
	}
	secs := hours*3600 + mins*60
	if raw[0] == '-' {
		secs = -secs
	}
	return time.FixedZone(raw, secs)
}

func shSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
}
