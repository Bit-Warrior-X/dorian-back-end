package api

import (
	"crypto/sha256"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Edge auth capabilities (EDGE_TOKEN_TRANSPORT_SPEC.md, phase 2).
//
// An edge that verifies the v1 HMAC signature on every /API/* route advertises
// "hmac-v1" in auth_caps on each report_edge_metrics (about once a minute). For
// those edges the panel signs every request and no longer puts the token in
// the body, the query string or an Authorization header. Every other edge keeps
// receiving the legacy fields. The registry is in memory: after a panel restart
// each edge is treated as legacy until its next metrics report.

const edgeAuthCapHMACv1 = "hmac-v1"

var (
	edgeAuthMu          sync.RWMutex
	edgeAuthHMACOnly    = map[[32]byte]time.Time{}
	edgeAuthForceLegacy bool
)

// configureEdgeAuth applies the EDGE_LEGACY_TOKEN_AUTH rollback switch.
func configureEdgeAuth(forceLegacy bool) {
	edgeAuthMu.Lock()
	defer edgeAuthMu.Unlock()
	edgeAuthForceLegacy = forceLegacy
}

func edgeAuthKey(token string) [32]byte {
	return sha256.Sum256([]byte(strings.TrimSpace(token)))
}

// recordEdgeAuthCaps stores what an edge advertised in its latest report. An
// edge that stops advertising hmac-v1 (e.g. after a downgrade) falls back to
// legacy auth on the very next push.
func recordEdgeAuthCaps(token string, caps []string) {
	if strings.TrimSpace(token) == "" {
		return
	}
	supported := false
	for _, c := range caps {
		if strings.EqualFold(strings.TrimSpace(c), edgeAuthCapHMACv1) {
			supported = true
			break
		}
	}
	key := edgeAuthKey(token)
	edgeAuthMu.Lock()
	defer edgeAuthMu.Unlock()
	if supported {
		edgeAuthHMACOnly[key] = time.Now()
	} else {
		delete(edgeAuthHMACOnly, key)
	}
}

// edgeUsesHMACOnly reports whether requests to the edge with this token must
// carry the signature only, with no token anywhere in the request.
func edgeUsesHMACOnly(token string) bool {
	if strings.TrimSpace(token) == "" {
		return false
	}
	edgeAuthMu.RLock()
	defer edgeAuthMu.RUnlock()
	if edgeAuthForceLegacy {
		return false
	}
	_, ok := edgeAuthHMACOnly[edgeAuthKey(token)]
	return ok
}

// legacyEdgeToken returns the token to embed in a request body or query for
// legacy edges, and "" for edges that authenticate by signature only.
func legacyEdgeToken(token string) string {
	token = strings.TrimSpace(token)
	if edgeUsesHMACOnly(token) {
		return ""
	}
	return token
}

// edgeAuthErrorMessage turns an edge 401 into an operator-facing message, so
// signature problems are not mistaken for the 403 "layer not entitled" case.
func edgeAuthErrorMessage(status int, body string) (string, bool) {
	if status != http.StatusUnauthorized {
		return "", false
	}
	reason := strings.TrimSpace(body)
	switch {
	case strings.Contains(reason, "stale_timestamp"):
		return "edge rejected the request signature: clocks differ by more than 5 minutes (check NTP on the edge and the panel)", true
	case strings.Contains(reason, "replayed"):
		return "edge rejected a replayed request; retry the action", true
	case strings.Contains(reason, "missing_signature"), strings.Contains(reason, "bad_signature"):
		return "edge rejected the request signature: the edge token in Dorian does not match the edge", true
	default:
		return "edge rejected the panel's authentication (401)", true
	}
}
