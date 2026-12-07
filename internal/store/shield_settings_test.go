package store

import "testing"

func TestNormalizeShieldSettingsDefaults(t *testing.T) {
	got := NormalizeShieldSettings(ShieldSettings{})
	if got.Tier != ShieldTierFull {
		t.Fatalf("tier=%q want full", got.Tier)
	}
	if got.AttackMode != ShieldAttackModeAuto {
		t.Fatalf("attackMode=%q want auto", got.AttackMode)
	}
	if got.SmartMode != ShieldSmartModeOff {
		t.Fatalf("smartMode=%q want off", got.SmartMode)
	}
	if got.Profile != ShieldProfileXtream {
		t.Fatalf("profile=%q want xtream", got.Profile)
	}
	if got.APILimitPerIPMinute != 120 {
		t.Fatalf("apiLimit=%d want 120", got.APILimitPerIPMinute)
	}
}

func TestNormalizeShieldSettingsEnums(t *testing.T) {
	got := NormalizeShieldSettings(ShieldSettings{
		Tier:       "LIMITED",
		AttackMode: "always",
		SmartMode:  "on",
	})
	if got.Tier != ShieldTierLimited {
		t.Fatalf("tier=%q", got.Tier)
	}
	if got.AttackMode != ShieldAttackModeAlways {
		t.Fatalf("attackMode=%q", got.AttackMode)
	}
	if got.SmartMode != ShieldSmartModeOn {
		t.Fatalf("smartMode=%q", got.SmartMode)
	}
}

// Shield is an opt-in add-on: a new site gets no IPTV checks and no scan-trap
// bans (they ban WordPress admins), only rules its owner turns on.
func TestDefaultShieldSettingsAddonOff(t *testing.T) {
	got := DefaultShieldSettings()
	if got.Enabled {
		t.Fatal("Shield add-on enabled by default")
	}
	if got.ScanTrapEnabled {
		t.Fatal("scan traps on by default")
	}
	if got.SmartMode != ShieldSmartModeOff {
		t.Fatalf("smartMode=%q want off", got.SmartMode)
	}
}
