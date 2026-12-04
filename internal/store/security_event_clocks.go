package store

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// ReqIDStartTime decodes the start second embedded in a Sparta/Angelos req_id
// (unix seconds in the bits above the low 20). ok is false for ids that do not
// decode to a plausible time.
func ReqIDStartTime(reqID string) (time.Time, bool) {
	id, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(reqID), "req_"), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	at := time.Unix(int64(id>>20), 0).UTC()
	if at.Year() < 2024 || at.After(time.Now().Add(24*time.Hour)) {
		return time.Time{}, false
	}
	return at, true
}

// applyL7PeriodClocks replaces report-arrival times on L7 periods with the edge
// incident clocks stored in l7_attacks, matching what Attack Console shows.
func (store *securityEventStore) applyL7PeriodClocks(ctx context.Context, periods []SecurityEventPeriod) error {
	indexByReq := map[string][]int{}
	args := []any{}
	for i := range periods {
		if !strings.EqualFold(periods[i].Layer, "L7") {
			continue
		}
		reqID := strings.TrimSpace(periods[i].ReqID)
		if reqID == "" || strings.HasPrefix(reqID, "event:") {
			continue
		}
		if _, seen := indexByReq[reqID]; !seen {
			args = append(args, reqID)
		}
		indexByReq[reqID] = append(indexByReq[reqID], i)
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := store.db.QueryContext(ctx, `
		SELECT req_id, incident_json FROM l7_attacks
		WHERE req_id IN (`+sqlPlaceholders(len(args))+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var reqID, raw string
		if err := rows.Scan(&reqID, &raw); err != nil {
			return err
		}
		var incident L7AttackIncident
		if err := json.Unmarshal([]byte(raw), &incident); err != nil {
			continue
		}
		NormalizeL7IncidentClocks(&incident)
		if incident.StartedAt <= 0 {
			continue
		}
		started := time.Unix(incident.StartedAt, 0).UTC().Format(time.RFC3339)
		ended := ""
		if incident.EndedAt != nil && *incident.EndedAt > 0 {
			ended = time.Unix(*incident.EndedAt, 0).UTC().Format(time.RFC3339)
		}
		for _, idx := range indexByReq[reqID] {
			periods[idx].StartedAt = started
			if ended != "" && periods[idx].Status != "ongoing" {
				periods[idx].EndedAt = ended
			}
		}
	}
	return rows.Err()
}
