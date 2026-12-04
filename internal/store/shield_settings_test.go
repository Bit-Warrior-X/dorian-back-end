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
	if got.SmartMode != ShieldSmartModeMonitor {
		t.Fatalf("smartMode=%q want monitor", got.SmartMode)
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
