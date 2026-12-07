package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"vue-project-backend/internal/store"
)

type reportSharingPayload struct {
	Token string                        `json:"token"`
	Event store.ShieldSharingEventInput `json:"event"`
	// Flat fields also accepted for simpler edge agents.
	SiteID        int64    `json:"site_id"`
	Username      string   `json:"username"`
	Kind          string   `json:"kind"`
	IPCount       int      `json:"ip_count"`
	ProviderCount int      `json:"provider_count"`
	IPs           []string `json:"ips"`
	Providers     []string `json:"providers"`
	Detail        string   `json:"detail"`
}

type reportMacScanPayload struct {
	Token    string `json:"token"`
	SiteID   int64  `json:"site_id"`
	IP       string `json:"ip"`
	MACCount int    `json:"mac_count"`
	Detail   string `json:"detail"`
}

func reportSharingEventHandler(
	servers store.ServerStore,
	sharing store.ShieldSharingStore,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		var payload reportSharingPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		token := strings.TrimSpace(payload.Token)
		if token == "" {
			if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				token = strings.TrimSpace(auth[7:])
			}
		}
		if token == "" {
			writeError(w, http.StatusForbidden, "missing token")
			return
		}
		server, err := servers.GetByToken(r.Context(), token)
		if err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusForbidden, "invalid token")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to resolve edge")
			return
		}

		input := payload.Event
		if input.SiteID == 0 {
			input.SiteID = payload.SiteID
		}
		if strings.TrimSpace(input.Username) == "" {
			input.Username = payload.Username
		}
		if strings.TrimSpace(input.Kind) == "" {
			input.Kind = payload.Kind
		}
		if input.IPCount == 0 {
			input.IPCount = payload.IPCount
		}
		if input.ProviderCount == 0 {
			input.ProviderCount = payload.ProviderCount
		}
		if len(input.IPs) == 0 {
			input.IPs = payload.IPs
		}
		if len(input.Providers) == 0 {
			input.Providers = payload.Providers
		}
		if strings.TrimSpace(input.Detail) == "" {
			input.Detail = payload.Detail
		}

		created, err := sharing.CreateEvent(r.Context(), server.ID, input)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, created)
	}
}

func reportShieldDecisionHandler(
	servers store.ServerStore,
	decisions store.ShieldDecisionStore,
	attackAlerts *attackStateAlerts,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		var payload struct {
			Token    string `json:"token"`
			SiteID   int64  `json:"site_id"`
			IP       string `json:"ip"`
			Username string `json:"username"`
			Decision string `json:"decision"`
			DryRun   bool   `json:"dry_run"`
			Path     string `json:"path"`
			Detail   string `json:"detail"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		token := strings.TrimSpace(payload.Token)
		if token == "" {
			if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				token = strings.TrimSpace(auth[7:])
			}
		}
		if token == "" {
			writeError(w, http.StatusForbidden, "missing token")
			return
		}
		server, err := servers.GetByToken(r.Context(), token)
		if err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusForbidden, "invalid token")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to resolve edge")
			return
		}
		created, err := decisions.Create(r.Context(), server.ID, store.ShieldDecisionInput{
			SiteID:   payload.SiteID,
			IP:       payload.IP,
			Username: payload.Username,
			Decision: payload.Decision,
			DryRun:   payload.DryRun,
			Path:     payload.Path,
			Detail:   payload.Detail,
		})
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if attackAlerts != nil && strings.EqualFold(created.Decision, shieldDecisionAttackState) {
			// Off the edge's request: alarms touch several rows per user.
			go func(server store.Server, d store.ShieldDecision) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				attackAlerts.notify(ctx, server, d)
			}(server, created)
		}
		writeJSON(w, http.StatusCreated, created)
	}
}

func reportMacScanHandler(
	servers store.ServerStore,
	sharing store.ShieldSharingStore,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		var payload reportMacScanPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		token := strings.TrimSpace(payload.Token)
		if token == "" {
			if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				token = strings.TrimSpace(auth[7:])
			}
		}
		if token == "" {
			writeError(w, http.StatusForbidden, "missing token")
			return
		}
		server, err := servers.GetByToken(r.Context(), token)
		if err != nil {
			if store.IsNotFound(err) {
				writeError(w, http.StatusForbidden, "invalid token")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to resolve edge")
			return
		}
		created, err := sharing.CreateMacScan(r.Context(), server.ID, store.ShieldMacScanInput{
			SiteID:   payload.SiteID,
			IP:       payload.IP,
			MACCount: payload.MACCount,
			Detail:   payload.Detail,
		})
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, created)
	}
}
