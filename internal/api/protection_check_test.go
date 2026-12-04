package api

import "testing"

func TestNormalizeCheckPath(t *testing.T) {
	cases := map[string]string{
		"":                          "/",
		"api/health":                "/api/health",
		"/api/health":               "/api/health",
		"https://example.com/x?y=1": "/x?y=1",
		"http://example.com":        "/",
	}
	for in, want := range cases {
		if got := normalizeCheckPath(in); got != want {
			t.Fatalf("normalizeCheckPath(%q)=%q want %q", in, got, want)
		}
	}
}

func TestMatchWafURL(t *testing.T) {
	if !matchWafURL("/*", "/anything") {
		t.Fatal("/* should match all")
	}
	if !matchWafURL("/api/v1/health", "/api/v1/health") {
		t.Fatal("exact match")
	}
	if !matchWafURL("^/admin/.*", "/admin/users") {
		t.Fatal("regex match")
	}
	if matchWafURL("/only", "/other") {
		t.Fatal("should not match")
	}
}

func TestMatchWafMethod(t *testing.T) {
	if !matchWafMethod("GET, POST", "post") {
		t.Fatal("method list")
	}
	if matchWafMethod("GET", "POST") {
		t.Fatal("method mismatch")
	}
}

func TestMatchScanTrap(t *testing.T) {
	if !matchScanTrap("/.env") {
		t.Fatal("expected .env trap")
	}
	if matchScanTrap("/api/health") {
		t.Fatal("health should not trap")
	}
}

func TestCombineProtectionVerdicts(t *testing.T) {
	if got := combineProtectionVerdicts("allow", "block"); got != "block" {
		t.Fatalf("got %s", got)
	}
	if got := combineProtectionVerdicts("block", "dry_run"); got != "block" {
		t.Fatalf("got %s", got)
	}
}

func TestCountryInList(t *testing.T) {
	if !countryInList("CN, RU, IR", "cn") {
		t.Fatal("expected CN listed")
	}
	if countryInList("CN, RU", "US") {
		t.Fatal("US should not be listed")
	}
	// Packs seed English names; the test form sends ISO codes.
	if !countryInList("China, Russia, Iran, North Korea", "RU") {
		t.Fatal("RU should match Russia")
	}
	if !countryInList("China, Russia, Iran, North Korea", "KP") {
		t.Fatal("KP should match North Korea")
	}
	if !countryInList("Russia", "russia") {
		t.Fatal("name/name should match")
	}
	if countryInList("China, Russia", "US") {
		t.Fatal("US should not match China/Russia")
	}
}

func TestRateLimitMatchFlood(t *testing.T) {
	m := rateLimitMatch("anti_cc", 1, "/*", "Deny", 200, 10, 50, 10, 0, "Anti-CC.")
	if m.Outcome != "block" {
		t.Fatalf("expected block, got %s (%s)", m.Outcome, m.Detail)
	}
	m = rateLimitMatch("anti_cc", 1, "/*", "Deny", 5, 10, 50, 10, 0, "Anti-CC.")
	if m.Outcome != "allow" {
		t.Fatalf("expected allow, got %s", m.Outcome)
	}
}

func TestResponseCodeMatches(t *testing.T) {
	if !responseCodeMatches("404", "404") {
		t.Fatal("exact")
	}
	if !responseCodeMatches("not 200", "404") {
		t.Fatal("not 200")
	}
	if responseCodeMatches("not 200", "200") {
		t.Fatal("should not match 200")
	}
}
