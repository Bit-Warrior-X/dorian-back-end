package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vue-project-backend/internal/config"
)

// A by-hand tier change bills nobody, so it must say why; without a reason it is
// refused before anything is deployed (the nil store would panic if it were used).
func TestUpgradeLicenseRequiresReason(t *testing.T) {
	for name, body := range map[string]string{
		"missing": `{"licenseType":"Unified","billingPeriod":"Annual"}`,
		"blank":   `{"licenseType":"Unified","billingPeriod":"Annual","reason":"   "}`,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/servers/7/upgrade-license", strings.NewReader(body))
			req = req.WithContext(contextWithAuthPrincipal(req.Context(), AuthPrincipal{UserID: 1, Role: "Admin"}))
			rec := httptest.NewRecorder()
			handleServerUpgradeLicense(rec, req, config.Config{}, nil, 7)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "reason is required") {
				t.Fatalf("got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}
