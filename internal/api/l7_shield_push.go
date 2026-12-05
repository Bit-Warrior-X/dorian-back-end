package api

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"vue-project-backend/internal/store"
)

// l7ShieldPayload is pushed to Angelos POST /API/L7/l7_update_shield
// and nested under l7_update_site as "shield".
// Older Angelos authenticates this route with body `token` (edge servers.token);
// edges advertising hmac-v1 get the signature only (see edge_auth.go).
type l7ShieldPayload struct {
	Token       string                       `json:"token,omitempty"`
	SiteID      int64                        `json:"site_id"`
	Domain      string                       `json:"domain"`
	Settings    store.ShieldSettings         `json:"settings"`
	Filters     []store.ShieldRequestFilter  `json:"filters"`
	UserBlocks  []l7ShieldUserBlockPayload   `json:"user_blocks"`
	ClosedUsers []l7ShieldClosedUserPayload  `json:"closed_users"`
}

type l7ShieldUserBlockPayload struct {
	Username  string     `json:"username"`
	Permanent bool       `json:"permanent"`
	Reason    string     `json:"reason,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

type l7ShieldClosedUserPayload struct {
	Username    string     `json:"username"`
	Status      string     `json:"status"`
	OpensAt     *time.Time `json:"opensAt,omitempty"`
	CloseCount  int        `json:"closeCount"`
	ReopenCount int        `json:"reopenCount"`
	LastReason  string     `json:"lastReason,omitempty"`
}

func buildL7ShieldPayload(
	ctx context.Context,
	site store.Site,
	deps siteL7Stores,
) (l7ShieldPayload, error) {
	out := l7ShieldPayload{
		SiteID:      site.ID,
		Domain:      site.Domain,
		Settings:    store.DefaultShieldSettings(),
		Filters:     []store.ShieldRequestFilter{},
		UserBlocks:  []l7ShieldUserBlockPayload{},
		ClosedUsers: []l7ShieldClosedUserPayload{},
	}
	if deps.shieldSettings == nil {
		return out, nil
	}
	settings, err := deps.shieldSettings.Get(ctx, site.ID)
	if err != nil {
		return out, fmt.Errorf("load shield settings: %w", err)
	}
	out.Settings = settings

	if deps.shieldFilters != nil {
		filters, err := deps.shieldFilters.ListBySite(ctx, site.ID)
		if err != nil {
			return out, fmt.Errorf("load shield filters: %w", err)
		}
		if filters != nil {
			out.Filters = filters
		}
	}
	if deps.shieldUserBlocks != nil {
		blocks, err := deps.shieldUserBlocks.ListBySite(ctx, site.ID)
		if err != nil {
			return out, fmt.Errorf("load shield user blocks: %w", err)
		}
		for _, b := range blocks {
			out.UserBlocks = append(out.UserBlocks, l7ShieldUserBlockPayload{
				Username:  b.Username,
				Permanent: b.Permanent,
				Reason:    b.Reason,
				ExpiresAt: b.ExpiresAt,
			})
		}
	}
	if deps.shieldSharing != nil {
		closed, err := deps.shieldSharing.ListClosed(ctx, site.ID)
		if err != nil {
			return out, fmt.Errorf("load shield closed users: %w", err)
		}
		for _, c := range closed {
			// Edge only needs actively denied users; open means clear local gate.
			if c.Status != store.ShieldClosedStatusClosed && c.Status != store.ShieldClosedStatusPermanent {
				continue
			}
			out.ClosedUsers = append(out.ClosedUsers, l7ShieldClosedUserPayload{
				Username:    c.Username,
				Status:      c.Status,
				OpensAt:     c.OpensAt,
				CloseCount:  c.CloseCount,
				ReopenCount: c.ReopenCount,
				LastReason:  c.LastReason,
			})
		}
	}
	return out, nil
}

// callL7UpdateShield pushes Proxy Shield config to all edges assigned to the site.
func callL7UpdateShield(
	ctx context.Context,
	servers store.ServerStore,
	sites store.SiteStore,
	siteID int64,
	deps siteL7Stores,
) error {
	if siteID <= 0 {
		return fmt.Errorf("invalid site id")
	}
	if deps.shieldSettings == nil {
		return nil
	}
	site, err := sites.Get(ctx, siteID)
	if err != nil {
		return fmt.Errorf("load site: %w", err)
	}
	payload, err := buildL7ShieldPayload(ctx, site, deps)
	if err != nil {
		return err
	}
	return postL7ToSiteEdgeServers(ctx, servers, sites, siteID, "/API/L7/l7_update_shield", func(edgeID int64, server store.ServerView) ([]byte, error) {
		out := payload
		out.Token = legacyEdgeToken(server.Token)
		return json.Marshal(out)
	})
}
