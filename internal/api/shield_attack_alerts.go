package api

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"

	"vue-project-backend/internal/store"
)

// Edges report per-site Attack mode changes as Shield decision
// "attack_state" with detail "armed ...", "peak ..." or "ended ...". Each
// attack (one edge, one site, from its "armed" report) becomes one panel
// alarm for the site's owners and every active admin: opened when armed,
// updated on new peaks, resolved when it ends. The decisions themselves stay
// in the Shield decision log.
const shieldDecisionAttackState = "attack_state"

type attackStateAlerts struct {
	db            *sql.DB
	notifications store.NotificationStore
	sites         store.SiteStore
}

func newAttackStateAlerts(db *sql.DB, sites store.SiteStore) *attackStateAlerts {
	if db == nil {
		return nil
	}
	return &attackStateAlerts{db: db, notifications: withWebhookNotifications(store.NewNotificationStore(db)), sites: sites}
}

// attackStatePhase returns "armed", "peak" or "ended" from a decision detail.
func attackStatePhase(detail string) string {
	d := strings.ToLower(strings.TrimSpace(detail))
	for _, p := range []string{"armed", "peak", "ended"} {
		if strings.HasPrefix(d, p) {
			return p
		}
	}
	return ""
}

// attackStateAlert builds the alarm text for one phase.
func attackStateAlert(phase, domain, serverName, detail string) (title, body, severity, status string) {
	where := domain
	if serverName != "" {
		where = fmt.Sprintf("%s (edge %s)", domain, serverName)
	}
	switch phase {
	case "ended":
		return fmt.Sprintf("Attack mode ended: %s", domain),
			fmt.Sprintf("Traffic to %s is back to normal: %s.", where, detail),
			"info", "resolved"
	case "peak":
		return fmt.Sprintf("Attack mode on: %s", domain),
			fmt.Sprintf("%s is under a request flood; new peak: %s. New IPs are rate-limited; viewers already connected are not affected.", where, detail),
			"critical", "active"
	default:
		return fmt.Sprintf("Attack mode on: %s", domain),
			fmt.Sprintf("%s is under a request flood (%s). New IPs are rate-limited; viewers already connected are not affected.", where, detail),
			"critical", "active"
	}
}

func (a *attackStateAlerts) recipients(ctx context.Context, siteID int64) ([]int64, error) {
	rows, err := a.db.QueryContext(ctx, `
		SELECT id FROM users WHERE role = 'Admin' AND status = 'Active'
		UNION
		SELECT l.user_id FROM licenses l
		JOIN users u ON u.id = l.user_id AND u.status = 'Active'
		WHERE l.scope = 'site' AND l.target_id = ? AND l.status <> 'cancelled'`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// episodeID is the id of the "armed" decision that opened this attack; for
// the "armed" report itself it is that decision's own id.
func (a *attackStateAlerts) episodeID(ctx context.Context, d store.ShieldDecision, phase string) (int64, error) {
	if phase == "armed" {
		return d.ID, nil
	}
	var id int64
	err := a.db.QueryRowContext(ctx, `
		SELECT id FROM shield_decisions
		WHERE site_id = ? AND server_id = ? AND decision = ? AND detail LIKE 'armed%' AND id <= ?
		ORDER BY id DESC LIMIT 1`,
		d.SiteID, d.ServerID, shieldDecisionAttackState, d.ID).Scan(&id)
	return id, err
}

func (a *attackStateAlerts) notify(ctx context.Context, server store.Server, d store.ShieldDecision) {
	if a == nil || !strings.EqualFold(d.Decision, shieldDecisionAttackState) {
		return
	}
	phase := attackStatePhase(d.Detail)
	if phase == "" {
		return
	}
	episode, err := a.episodeID(ctx, d, phase)
	if err != nil {
		// No "armed" report on record (lost or pruned): nothing to update.
		if err != sql.ErrNoRows {
			log.Printf("[api] attack mode alert: episode site=%d: %v", d.SiteID, err)
		}
		return
	}
	domain := fmt.Sprintf("site %d", d.SiteID)
	if a.sites != nil {
		if site, err := a.sites.Get(ctx, d.SiteID); err == nil && site.Domain != "" {
			domain = site.Domain
		}
	}
	users, err := a.recipients(ctx, d.SiteID)
	if err != nil {
		log.Printf("[api] attack mode alert: recipients site=%d: %v", d.SiteID, err)
		return
	}
	title, body, severity, status := attackStateAlert(phase, domain, server.Name, d.Detail)
	serverID := server.ID
	for _, uid := range users {
		if _, err := a.notifications.Upsert(ctx, uid, store.NotificationInput{
			EventKey:   fmt.Sprintf("site-attack-%d", episode),
			Kind:       "attack",
			Severity:   severity,
			Title:      title,
			Body:       body,
			Status:     status,
			ServerID:   &serverID,
			ServerName: server.Name,
			At:         time.Now().UTC(),
		}); err != nil {
			log.Printf("[api] attack mode alert: notify user=%d site=%d: %v", uid, d.SiteID, err)
		}
	}
}
