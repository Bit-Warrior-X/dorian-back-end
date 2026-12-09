package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vue-project-backend/internal/store"
)

// Edge license HTTP API (Angelos). See PANEL_EDGE_LICENSE_INTEGRATION.md.
const (
	edgeLicenseDeployPath = "/API/license/deploy"
	edgeLicenseSitesPath  = "/API/license/sites"
)

type edgeLicenseDeployRequest struct {
	Token                 string            `json:"token,omitempty"`
	Format                string            `json:"format,omitempty"`
	Edge                  string            `json:"edge,omitempty"`
	Components            map[string]string `json:"components,omitempty"`
	BridgeLicense         string            `json:"bridge_license,omitempty"`
	BridgeLicenseEncoding string            `json:"bridge_license_encoding,omitempty"`
	// Legacy classic-only fields (migration).
	License         string `json:"license,omitempty"`
	LicenseEncoding string `json:"license_encoding,omitempty"`
}

type edgeLicenseDeployResponse struct {
	LicenseType   string `json:"license_type"`
	LicenseState  string `json:"license_state"`
	AllowsL4      bool   `json:"allows_l4"`
	AllowsL7      bool   `json:"allows_l7"`
	ConfigLocked  bool   `json:"config_locked"`
	Description   string `json:"description"`
	Message       string `json:"message"`
	Error         string `json:"error"`
}

type edgeSiteLicenseInstallRequest struct {
	Token   string `json:"token,omitempty"`
	SiteID  int64  `json:"site_id"`
	Format  string `json:"format,omitempty"`
	License string `json:"license"` // signed dorian.v2 site token (or legacy JSON during migration)
}

type mintSiteEntitlementResponse struct {
	Format      string `json:"format"`
	SiteID      int64  `json:"site_id"`
	LicenseKind string `json:"license_kind"`
	MachineID   string `json:"machine_id"`
	ExpUnix     int64  `json:"exp_unix"`
	License     string `json:"license"`
}

type edgeLicenseHTTPError struct {
	Status int
	Body   string
	Path   string
}

func (e *edgeLicenseHTTPError) Error() string {
	if e == nil {
		return "edge license request failed"
	}
	msg := summarizeEdgeLicenseStatus(e.Status, e.Body)
	if msg != "" {
		return fmt.Sprintf("%s: %s", e.Path, msg)
	}
	body := strings.TrimSpace(e.Body)
	if body == "" || looksLikeHTML(body) {
		return fmt.Sprintf("%s returned status %d", e.Path, e.Status)
	}
	return fmt.Sprintf("%s returned status %d: %s", e.Path, e.Status, body)
}

func summarizeEdgeLicenseStatus(status int, body string) string {
	trimmed := strings.TrimSpace(body)
	if msg, ok := edgeAuthErrorMessage(status, trimmed); ok { // 401
		return msg
	}
	switch status {
	case http.StatusLocked: // 423
		return "license config locked on edge (expired/frozen); renew before changing config"
	case http.StatusForbidden: // 403
		return "edge product type does not allow this layer"
	case http.StatusPaymentRequired: // 402
		return "site is not entitled on this edge (missing or invalid sites/<id>.dlic)"
	case http.StatusBadRequest: // 400
		if trimmed != "" && !looksLikeHTML(trimmed) {
			return "bad entitlement request: " + truncateForLog(trimmed, 240)
		}
		return "bad or unsigned entitlement token"
	}
	return ""
}

func truncateForLog(s string, n int) string {
	s = strings.TrimSpace(s)
	if n <= 0 || len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func formatL7StatusForOperator(err error) string {
	var statusErr *l7StatusError
	if errorsAsL7(err, &statusErr) {
		if msg := summarizeEdgeLicenseStatus(statusErr.Status, statusErr.Body); msg != "" {
			return msg
		}
	}
	var edgeErr *edgeLicenseHTTPError
	if errorsAsEdgeLicense(err, &edgeErr) {
		if msg, ok := edgeAuthErrorMessage(edgeErr.Status, edgeErr.Body); ok {
			return msg
		}
		return edgeErr.Error()
	}
	return err.Error()
}

func errorsAsL7(err error, target **l7StatusError) bool {
	if err == nil || target == nil {
		return false
	}
	return errors.As(err, target)
}

func errorsAsEdgeLicense(err error, target **edgeLicenseHTTPError) bool {
	if err == nil || target == nil {
		return false
	}
	return errors.As(err, target)
}

// edgeLicenseAPIUnsupported is true when the edge agent has no /API/license/*
// routes yet (older Angelos). Callers should fail-open for site entitlements.
func edgeLicenseAPIUnsupported(err error) bool {
	var edgeErr *edgeLicenseHTTPError
	if !errorsAsEdgeLicense(err, &edgeErr) || edgeErr == nil {
		return false
	}
	return edgeErr.Status == http.StatusNotFound
}

// durationDaysUntil returns whole days from now until end (ceil), at least 1.
// Used so classic license.lic expiry matches panel current_period_end (no +14 grace baked in).
func durationDaysUntil(end, now time.Time) int {
	if end.IsZero() {
		return 1
	}
	hours := end.UTC().Sub(now.UTC()).Hours()
	days := int(math.Ceil(hours / 24))
	if days < 1 {
		return 1
	}
	if days > 3650 {
		return 3650
	}
	return days
}

func deployEdgeLicenseRequest(ctx context.Context, server store.ServerView, payload edgeLicenseDeployRequest) (edgeLicenseDeployResponse, error) {
	if strings.TrimSpace(server.IP) == "" || strings.TrimSpace(server.Token) == "" {
		return edgeLicenseDeployResponse{}, fmt.Errorf("server missing ip or token")
	}
	payload.Token = legacyEdgeToken(server.Token)
	body, err := json.Marshal(payload)
	if err != nil {
		return edgeLicenseDeployResponse{}, err
	}
	req, err := newL7EdgeRequest(ctx, server, edgeLicenseDeployPath, body)
	if err != nil {
		return edgeLicenseDeployResponse{}, err
	}
	resp, err := l7EdgeClient.Do(req)
	if err != nil {
		return edgeLicenseDeployResponse{}, fmt.Errorf("license deploy request failed: %w", err)
	}
	defer resp.Body.Close()
	limited, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return edgeLicenseDeployResponse{}, &edgeLicenseHTTPError{
			Status: resp.StatusCode,
			Body:   string(limited),
			Path:   edgeLicenseDeployPath,
		}
	}
	var decoded edgeLicenseDeployResponse
	if len(bytes.TrimSpace(limited)) > 0 {
		_ = json.Unmarshal(limited, &decoded)
	}
	return decoded, nil
}

// deployEdgeLicense posts a classic-only bridge (migration / fallback).
func deployEdgeLicense(ctx context.Context, server store.ServerView, licenseBody string) (edgeLicenseDeployResponse, error) {
	licenseBody = strings.TrimSpace(licenseBody)
	if licenseBody == "" {
		return edgeLicenseDeployResponse{}, fmt.Errorf("empty license body")
	}
	return deployEdgeLicenseRequest(ctx, server, edgeLicenseDeployRequest{
		License:         licenseBody,
		LicenseEncoding: "plain",
	})
}

func installEdgeSiteLicense(ctx context.Context, server store.ServerView, siteID int64, kind string, state string, expiresAt time.Time, machineID string) error {
	if siteID <= 0 {
		return fmt.Errorf("invalid site id")
	}
	if strings.TrimSpace(server.IP) == "" || strings.TrimSpace(server.Token) == "" {
		return fmt.Errorf("server missing ip or token")
	}
	kind = strings.TrimSpace(kind)
	if kind == "" {
		kind = store.LicenseKindSiteOwn
	}
	state = strings.TrimSpace(state)
	if state == "" {
		state = store.LicenseStatusActive
	}

	// Prefer signed dorian.v2 site token (PANEL_EDGE_LICENSE_INTEGRATION §3.3).
	token, mintErr := mintSiteEntitlement(ctx, server, siteID, kind, expiresAt)
	if mintErr == nil {
		v2Err := postEdgeSiteLicense(ctx, server, edgeSiteLicenseInstallRequest{
			Token:   strings.TrimSpace(server.Token),
			SiteID:  siteID,
			Format:  "dorian.v2",
			License: token,
		})
		if v2Err == nil {
			return nil
		}
		// Missing /API/license/sites on very old Angelos — callers may fail-open.
		if edgeLicenseAPIUnsupported(v2Err) {
			return v2Err
		}
		// Non-400 errors (403/402/5xx) are real failures; do not downgrade to classic.
		if !isEdgeLicenseBadRequest(v2Err) {
			return v2Err
		}
		log.Printf("[api] edge site license server=%d site=%d: dorian.v2 rejected (%v); trying classic JSON for older Angelos",
			server.ID, siteID, v2Err)
	} else {
		log.Printf("[api] edge site license server=%d site=%d: mint_site_entitlement failed (%v); trying classic JSON for older Angelos",
			server.ID, siteID, mintErr)
	}

	// Older Angelos (pre-dorian.v2) expects an unsigned license object → sites/<id>.lic.
	classicErr := postClassicEdgeSiteLicense(ctx, server, siteID, kind, state, expiresAt, machineID)
	if classicErr == nil {
		return nil
	}

	// Modern Angelos rejects unsigned licenses. Prefer the mint failure so operators
	// fix deploy_license / signing keys instead of chasing a misleading "Unsigned…" toast.
	if edgeRequiresSignedSiteLicense(classicErr) {
		if mintErr != nil {
			return mintErr
		}
		return fmt.Errorf("edge requires dorian.v2 site license (unsigned classic install rejected): %w", classicErr)
	}
	return classicErr
}

func postClassicEdgeSiteLicense(
	ctx context.Context,
	server store.ServerView,
	siteID int64,
	kind string,
	state string,
	expiresAt time.Time,
	machineID string,
) error {
	classic := map[string]any{
		"site_id": siteID,
		"license": map[string]any{
			"site_id":      siteID,
			"license_kind": kind,
			"state":        state,
			"expires_at":   expiresAt.UTC().Format(time.RFC3339),
			"machine_id":   strings.TrimSpace(machineID),
		},
	}
	if token := legacyEdgeToken(server.Token); token != "" {
		classic["token"] = token
	}
	body, err := json.Marshal(classic)
	if err != nil {
		return err
	}
	req, err := newL7EdgeRequest(ctx, server, edgeLicenseSitesPath, body)
	if err != nil {
		return err
	}
	resp, err := l7EdgeClient.Do(req)
	if err != nil {
		return fmt.Errorf("site license install failed: %w", err)
	}
	defer resp.Body.Close()
	limited, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return &edgeLicenseHTTPError{
			Status: resp.StatusCode,
			Body:   string(limited),
			Path:   edgeLicenseSitesPath,
		}
	}
	return nil
}

func edgeRequiresSignedSiteLicense(err error) bool {
	var edgeErr *edgeLicenseHTTPError
	if !errorsAsEdgeLicense(err, &edgeErr) || edgeErr == nil {
		return strings.Contains(strings.ToLower(err.Error()), "unsigned site license") ||
			strings.Contains(strings.ToLower(err.Error()), "format=dorian.v2")
	}
	body := strings.ToLower(edgeErr.Body + " " + edgeErr.Error())
	return strings.Contains(body, "unsigned site license") ||
		strings.Contains(body, "format=dorian.v2") ||
		strings.Contains(body, "send format=dorian.v2")
}

func postEdgeSiteLicense(ctx context.Context, server store.ServerView, payload edgeSiteLicenseInstallRequest) error {
	payload.Token = legacyEdgeToken(server.Token)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := newL7EdgeRequest(ctx, server, edgeLicenseSitesPath, body)
	if err != nil {
		return err
	}
	resp, err := l7EdgeClient.Do(req)
	if err != nil {
		return fmt.Errorf("site license install failed: %w", err)
	}
	defer resp.Body.Close()
	limited, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return &edgeLicenseHTTPError{
			Status: resp.StatusCode,
			Body:   string(limited),
			Path:   edgeLicenseSitesPath,
		}
	}
	return nil
}

func deleteEdgeSiteLicense(ctx context.Context, server store.ServerView, siteID int64) error {
	if siteID <= 0 {
		return fmt.Errorf("invalid site id")
	}
	if strings.TrimSpace(server.IP) == "" || strings.TrimSpace(server.Token) == "" {
		return fmt.Errorf("server missing ip or token")
	}
	path := edgeLicenseSitesPath + "/" + strconv.FormatInt(siteID, 10)
	deleteBody := map[string]string{}
	if token := legacyEdgeToken(server.Token); token != "" {
		deleteBody["token"] = token
	}
	body, err := json.Marshal(deleteBody)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, l7EdgeURL(server.IP, path), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	signEdgeRequest(req, server.Token, body, time.Now())
	resp, err := l7EdgeClient.Do(req)
	if err != nil {
		return fmt.Errorf("site license delete failed: %w", err)
	}
	defer resp.Body.Close()
	limited, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	// 404 = already gone / older Angelos without site licenses — treat as ok for cleanup.
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return &edgeLicenseHTTPError{
			Status: resp.StatusCode,
			Body:   string(limited),
			Path:   path,
		}
	}
	return nil
}

// pushLicenseBundleToEdge prefers dorian.v2 deploy (§3.1), falling back to classic-only.
func pushLicenseBundleToEdge(ctx context.Context, server store.ServerView, deployResp deployCreateServerResponse) error {
	bridge := strings.TrimSpace(deployResp.BridgeLicense)
	if bridge == "" {
		bridge = strings.TrimSpace(deployResp.License)
	}
	if strings.EqualFold(strings.TrimSpace(deployResp.Format), "dorian.v2") &&
		strings.TrimSpace(deployResp.Edge) != "" && len(deployResp.Components) > 0 {
		// Include classic `license` alongside v2 so pre-v2 Angelos (Missing 'license')
		// and v2 Angelos (format=dorian.v2) both accept the same payload.
		result, err := deployEdgeLicenseRequest(ctx, server, edgeLicenseDeployRequest{
			Format:                "dorian.v2",
			Edge:                  strings.TrimSpace(deployResp.Edge),
			Components:            deployResp.Components,
			BridgeLicense:         bridge,
			BridgeLicenseEncoding: firstNonEmpty(strings.TrimSpace(deployResp.BridgeLicenseEncoding), "plain"),
			License:               bridge,
			LicenseEncoding:       "plain",
		})
		if err != nil {
			// Older Angelos may not accept format=dorian.v2 yet — try classic bridge.
			if edgeLicenseAPIUnsupported(err) || isEdgeLicenseBadRequest(err) {
				log.Printf("[api] edge license deploy server=%d: dorian.v2 rejected (%v); falling back to classic bridge", server.ID, err)
				if bridge == "" {
					return err
				}
				result, err = deployEdgeLicense(ctx, server, bridge)
				if err != nil {
					return err
				}
				log.Printf("[api] edge license deploy server=%d classic type=%q state=%q allows_l4=%v allows_l7=%v locked=%v",
					server.ID, result.LicenseType, result.LicenseState, result.AllowsL4, result.AllowsL7, result.ConfigLocked)
				return nil
			}
			return err
		}
		log.Printf("[api] edge license deploy server=%d dorian.v2 type=%q state=%q allows_l4=%v allows_l7=%v locked=%v",
			server.ID, result.LicenseType, result.LicenseState, result.AllowsL4, result.AllowsL7, result.ConfigLocked)
		return nil
	}
	if bridge == "" {
		return nil
	}
	result, err := deployEdgeLicense(ctx, server, bridge)
	if err != nil {
		return err
	}
	log.Printf("[api] edge license deploy server=%d classic type=%q state=%q allows_l4=%v allows_l7=%v locked=%v",
		server.ID, result.LicenseType, result.LicenseState, result.AllowsL4, result.AllowsL7, result.ConfigLocked)
	return nil
}

func isEdgeLicenseBadRequest(err error) bool {
	var edgeErr *edgeLicenseHTTPError
	return errorsAsEdgeLicense(err, &edgeErr) && edgeErr != nil && edgeErr.Status == http.StatusBadRequest
}

// mintSiteEntitlement asks deploy_license to sign a dorian.v2 site token with the
// same RSA key that signed this edge's classic bridge.
func mintSiteEntitlement(ctx context.Context, server store.ServerView, siteID int64, kind string, expiresAt time.Time) (string, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(panelDeployLicenseBaseURL), "/")
	if baseURL == "" {
		return "", fmt.Errorf("license server is not configured")
	}
	expUnix := expiresAt.UTC().Unix()
	if expiresAt.IsZero() {
		expUnix = time.Now().UTC().AddDate(0, 0, 30).Unix()
	}
	body, err := json.Marshal(map[string]any{
		"token":        strings.TrimSpace(server.Token),
		"site_id":      siteID,
		"license_kind": kind,
		"exp_unix":     expUnix,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/mint_site_entitlement", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	setLicenseServerAuth(req, panelLicenseServerAPIKey)
	resp, err := licenseServerClient.Do(req)
	if err != nil {
		return "", licenseServerUnavailableError(err)
	}
	defer resp.Body.Close()
	limited, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if resp.StatusCode >= http.StatusInternalServerError {
			return "", fmt.Errorf("license server is not working (HTTP %d)", resp.StatusCode)
		}
		return "", fmt.Errorf("license server rejected site entitlement (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(limited)))
	}
	var decoded mintSiteEntitlementResponse
	if err := json.Unmarshal(limited, &decoded); err != nil {
		return "", fmt.Errorf("license server returned an invalid site entitlement response")
	}
	token := strings.TrimSpace(decoded.License)
	if token == "" || !strings.HasPrefix(token, "dorian.v2.") {
		return "", fmt.Errorf("license server returned an invalid site entitlement token")
	}
	return token, nil
}

func licenseServerUnavailableError(err error) error {
	if err == nil {
		return fmt.Errorf("license server is not working")
	}
	msg := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded),
		strings.Contains(msg, "timeout"),
		strings.Contains(msg, "deadline exceeded"):
		return fmt.Errorf("license server is not working (timed out)")
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("license server request canceled")
	default:
		var opErr *net.OpError
		if errors.As(err, &opErr) ||
			strings.Contains(msg, "connection refused") ||
			strings.Contains(msg, "no such host") ||
			strings.Contains(msg, "network is unreachable") ||
			strings.Contains(msg, "connectex") {
			return fmt.Errorf("license server is not working")
		}
		return fmt.Errorf("license server is not working: %w", err)
	}
}

// panelOrderStore is set by NewRouter so site L7 pushes can install sites/<id>.dlic
// before config (PANEL_EDGE_LICENSE_INTEGRATION §3.3 / §4).
var panelOrderStore store.OrderStore

// panelSiteStore is set by NewRouter so an edge license reissue can re-send the
// licenses of the sites that edge hosts.
var panelSiteStore store.SiteStore

// panelDeployLicenseBaseURL is set by NewRouter for mint_site_entitlement.
var panelDeployLicenseBaseURL string

// panelLicenseServerAPIKey is set by NewRouter (LICENSE_SERVER_API_KEY).
var panelLicenseServerAPIKey string

// licenseServerClient bounds quick license-server calls (mint_site_entitlement);
// deploys use their own, longer DeployLicenseTimeoutSeconds client.
var licenseServerClient = &http.Client{Timeout: 30 * time.Second}

// licenseServerAPIKeyHeader authenticates the panel to deploy_license.
const licenseServerAPIKeyHeader = "X-Dorian-Api-Key"

// setLicenseServerAuth adds the license-server API key when one is configured.
func setLicenseServerAuth(req *http.Request, apiKey string) {
	if key := strings.TrimSpace(apiKey); key != "" {
		req.Header.Set(licenseServerAPIKeyHeader, key)
	}
}

func lookupInstallableSiteLicense(ctx context.Context, siteID int64) (store.License, bool) {
	if panelOrderStore == nil || siteID <= 0 {
		return store.License{}, false
	}
	license, err := panelOrderStore.LicenseFor(ctx, store.LicenseScopeSite, siteID)
	if err != nil {
		return store.License{}, false
	}
	switch license.Status {
	case store.LicenseStatusActive, store.LicenseStatusPastDue:
		return license, true
	default:
		return store.License{}, false
	}
}

// shieldAddonLicensed reports whether a site holds a current Proxy Shield
// add-on license. Without an order store (tests, tools) everything is licensed.
func shieldAddonLicensed(ctx context.Context, siteID int64) bool {
	if panelOrderStore == nil {
		return true
	}
	license, err := panelOrderStore.LicenseFor(ctx, store.LicenseScopeShield, siteID)
	if err != nil {
		return false
	}
	return licenseStillCovers(license)
}

// shieldAddonState describes the site's Shield add-on for the overview; nil
// when the panel does not bill licenses.
func shieldAddonState(ctx context.Context, siteID int64) *store.ShieldAddonState {
	if panelOrderStore == nil {
		return nil
	}
	license, err := panelOrderStore.LicenseFor(ctx, store.LicenseScopeShield, siteID)
	if err != nil {
		return &store.ShieldAddonState{}
	}
	end := license.CurrentPeriodEnd
	return &store.ShieldAddonState{
		Licensed: licenseStillCovers(license), LicenseID: license.ID,
		Status: license.Status, Period: license.Period, EndsAt: &end,
	}
}

// siteLicenseAssignBlock explains why a site cannot be placed on an edge yet.
func siteLicenseAssignBlock(ctx context.Context, siteID int64) string {
	if panelOrderStore == nil || siteID <= 0 {
		return ""
	}
	license, err := panelOrderStore.LicenseFor(ctx, store.LicenseScopeSite, siteID)
	if err != nil {
		if store.IsNotFound(err) {
			return "this site has no license yet — order site protection (or finish the site order) before assigning edges"
		}
		return ""
	}
	switch license.Status {
	case store.LicenseStatusCancelled:
		return "this site's license is cancelled — place a new site order to protect it again, then assign the edge"
	case store.LicenseStatusExpired:
		return "this site's license is expired — renew it before assigning edges"
	default:
		return ""
	}
}

func siteLicenseFileState(status string) string {
	if status == store.LicenseStatusPastDue {
		return store.LicenseStatusPastDue
	}
	return store.LicenseStatusActive
}

// installSiteLicenseOnAssignedEdges writes sites/<id>.dlic on every edge that hosts the site.
func installSiteLicenseOnAssignedEdges(
	ctx context.Context,
	servers store.ServerStore,
	sites store.SiteStore,
	siteID int64,
	kind string,
	state string,
	expiresAt time.Time,
) []string {
	warnings := make([]string, 0)
	edgeIDs, err := siteEdgeServerIDs(ctx, sites, siteID)
	if err != nil {
		return []string{err.Error()}
	}
	for _, edgeID := range edgeIDs {
		server, err := servers.GetView(ctx, edgeID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("edge #%d: %v", edgeID, err))
			continue
		}
		if err := installEdgeSiteLicense(ctx, server, siteID, kind, state, expiresAt, ""); err != nil {
			// Older Angelos without /API/license/sites fail-opens — do not surface as a setup warning.
			if edgeLicenseAPIUnsupported(err) {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("%s: %v", edgeLabel(server.Name, server.ID), formatL7StatusForOperator(err)))
		}
	}
	return warnings
}

// deleteSiteLicenseOnEdges removes sites/<id>.dlic from specific edges (e.g. after unassign).
func deleteSiteLicenseOnEdges(ctx context.Context, servers store.ServerStore, edgeIDs []int64, siteID int64) []string {
	warnings := make([]string, 0)
	for _, edgeID := range edgeIDs {
		if edgeID <= 0 {
			continue
		}
		server, err := servers.GetView(ctx, edgeID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("edge #%d: %v", edgeID, err))
			continue
		}
		if err := deleteEdgeSiteLicense(ctx, server, siteID); err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", edgeLabel(server.Name, server.ID), formatL7StatusForOperator(err)))
		}
	}
	return warnings
}

func removedServerIDs(before, after []int64) []int64 {
	keep := make(map[int64]bool, len(after))
	for _, id := range after {
		keep[id] = true
	}
	out := make([]int64, 0)
	for _, id := range before {
		if id > 0 && !keep[id] {
			out = append(out, id)
		}
	}
	return out
}

func deleteSiteLicenseOnAssignedEdges(ctx context.Context, servers store.ServerStore, sites store.SiteStore, siteID int64) []string {
	warnings := make([]string, 0)
	edgeIDs, err := siteEdgeServerIDs(ctx, sites, siteID)
	if err != nil {
		return []string{err.Error()}
	}
	for _, edgeID := range edgeIDs {
		server, err := servers.GetView(ctx, edgeID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("edge #%d: %v", edgeID, err))
			continue
		}
		if err := deleteEdgeSiteLicense(ctx, server, siteID); err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", edgeLabel(server.Name, server.ID), err))
		}
	}
	return warnings
}

// resendSiteLicensesOnEdge mints and installs again the license of every
// licensed site the edge hosts. An edge license renewal or upgrade gives the
// edge a new signing key, and Angelos accepts site tokens signed with the
// previous key only for a grace period (PREV_PUBKEY_GRACE_DAYS), so the sites
// need tokens signed with the new key. Returns one warning per failed site.
func resendSiteLicensesOnEdge(ctx context.Context, server store.ServerView) []string {
	if panelSiteStore == nil || panelOrderStore == nil || server.ID <= 0 {
		return nil
	}
	sites, err := panelSiteStore.List(ctx)
	if err != nil {
		return []string{fmt.Sprintf("list sites: %v", err)}
	}
	warnings := make([]string, 0)
	for _, site := range sites {
		if !containsID(site.ServerIDs, server.ID) {
			continue
		}
		license, ok := lookupInstallableSiteLicense(ctx, site.ID)
		if !ok {
			continue
		}
		err := installEdgeSiteLicense(ctx, server, site.ID, license.Kind, siteLicenseFileState(license.Status), license.CurrentPeriodEnd, "")
		if err != nil && !edgeLicenseAPIUnsupported(err) {
			warnings = append(warnings, fmt.Sprintf("%s: %v", site.Domain, err))
		}
	}
	return warnings
}
