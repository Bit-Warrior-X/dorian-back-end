package remotesvc

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var spartaArchiveReqFromName = regexp.MustCompile(`-req_(\d{6,32})\.log$`)

// SpartaAttackArchiveSummary is the header of one per-attack archive on an edge.
// Times are converted to UTC with the edge's current UTC offset.
type SpartaAttackArchiveSummary struct {
	ReqID    string
	Path     string
	Started  time.Time
	Ended    time.Time // zero while the archive is still open
	Duration time.Duration
	Classes  []string
	ModTime  time.Time
}

// ListSpartaAttackArchives reads the header block of every retained per-attack
// archive (req_id, started, ended, duration, classes) without loading bodies.
func ListSpartaAttackArchives(ctx context.Context, target SSHTarget) ([]SpartaAttackArchiveSummary, error) {
	client, err := dialSSH(ctx, target)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	script := `echo "WINDOW_TZ $(date +%z)"; ` +
		shPickDir("A", spartaAttackLogDir, spartaAttackLogDirShare) +
		`for f in "$A"/*-req_*.log ` + spartaAttackLogDirVarLog + `/*-req_*.log; do ` +
		`[ -f "$f" ] || continue; ` +
		`hdr() { sed -n "s/^# $1  *: *//p" "$f" | head -n 1; }; ` +
		`printf "ARCH\t%s\t%s\t%s\t%s\t%s\t%s\n" "$f" "$(hdr started)" "$(hdr ended)" "$(hdr duration)" "$(hdr classes)" "$(stat -c %Y "$f")"; ` +
		`done`
	out, err := runRemoteScript(client, "timeout 20 sh -c "+shSingleQuote(script))
	body := string(out)
	if err != nil && strings.TrimSpace(body) == "" {
		return nil, err
	}
	return parseSpartaAttackArchiveList(body), nil
}

func parseSpartaAttackArchiveList(raw string) []SpartaAttackArchiveSummary {
	loc := time.UTC
	out := []SpartaAttackArchiveSummary{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if match := edgeWindowTZLine.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
			loc = fixedZoneFromOffset(match[1])
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 7 || parts[0] != "ARCH" {
			continue
		}
		filePath := strings.TrimSpace(parts[1])
		match := spartaArchiveReqFromName.FindStringSubmatch(filePath)
		if match == nil {
			continue
		}
		item := SpartaAttackArchiveSummary{ReqID: match[1], Path: filePath}
		item.Started = parseEdgeWall(parts[2], loc)
		item.Ended = parseEdgeWall(parts[3], loc)
		if secs, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(parts[4]), "s"))); err == nil && secs >= 0 {
			item.Duration = time.Duration(secs) * time.Second
		}
		for _, class := range strings.FieldsFunc(strings.ToUpper(parts[5]), func(r rune) bool {
			return r == '+' || r == ',' || r == '|' || r == ' ' || r == '/'
		}) {
			if class != "" && class != "-" {
				item.Classes = append(item.Classes, class)
			}
		}
		if mod, err := strconv.ParseInt(strings.TrimSpace(parts[6]), 10, 64); err == nil && mod > 0 {
			item.ModTime = time.Unix(mod, 0).UTC()
		}
		out = append(out, item)
	}
	return out
}

func parseEdgeWall(raw string, loc *time.Location) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	wall, err := time.ParseInLocation("2006-01-02 15:04:05", strings.Replace(raw, "T", " ", 1), loc)
	if err != nil {
		return time.Time{}
	}
	return wall.UTC()
}
