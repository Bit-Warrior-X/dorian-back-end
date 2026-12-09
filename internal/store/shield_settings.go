package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// ShieldAttackMode controls how Attack mode behaves (panel-first; edge later).
const (
	ShieldAttackModeOff    = "off"
	ShieldAttackModeAuto   = "auto"
	ShieldAttackModeAlways = "always"
)

// ShieldSmartMode is the smart-detection posture.
const (
	ShieldSmartModeOff     = "off"
	ShieldSmartModeMonitor = "monitor"
	ShieldSmartModeOn      = "on"
)

// ShieldServiceType describes what the site serves; the panel uses it to show
// only the controls that apply (device-ID scans only make sense for set-top-box portals).
const (
	ShieldServiceGeneral   = "general"
	ShieldServiceWebsite   = "website"
	ShieldServiceAPI       = "api"
	ShieldServiceStreaming = "streaming"
)

// ShieldProfile is the application a site's Proxy Shield add-on protects.
// Shield is opt-in per site: with Enabled false only the general request rules
// below (access mode, direct IP, scan traps, filters, ASN / network type,
// smart detection, attack mode) apply. Those rules are part of every site's
// WAF and work for any website.
const (
	ShieldProfileXtream = "xtream" // Xtream Codes / XUI IPTV panels
)

// ShieldTier gates Full vs Limited UI (Phase 8; default full while building).
const (
	ShieldTierFull    = "full"
	ShieldTierLimited = "limited"
)

// ShieldSettings is the panel-side Proxy Shield configuration for a site.
type ShieldSettings struct {
	Tier        string `json:"tier"`
	ServiceType string `json:"serviceType"` // deprecated: use Enabled + Profile

	// Proxy Shield add-on. Enabled turns on the profile's application checks
	// (for Xtream: user blocks, sharing, device-ID scans, stream and API limits).
	Enabled bool   `json:"enabled"`
	Profile string `json:"profile"`

	// Attack mode (Phase 1)
	AttackMode         string  `json:"attackMode"`
	AttackThresholdRPM int     `json:"attackThresholdRpm"`
	AttackMultiple     float64 `json:"attackMultiple"`

	// Access (Phase 2)
	WhitelistOnly         bool   `json:"whitelistOnly"`
	MaintenanceMode       bool   `json:"maintenanceMode"`
	MaintenanceMessage    string `json:"maintenanceMessage"`
	APILimitPerIPMinute   int    `json:"apiLimitPerIpMinute"`
	ConcurrentStreamsIP   int    `json:"concurrentStreamsPerIp"`
	ConcurrentStreamsUser int    `json:"concurrentStreamsPerUser"`
	AutoBanHits           int    `json:"autoBanHits"`
	AutoBanWindowMin      int    `json:"autoBanWindowMinutes"`
	AutoBanDurationMin    int    `json:"autoBanDurationMinutes"`

	// Sharing (Phase 3)
	SharingEnabled        bool `json:"sharingEnabled"`
	SharingAlertIPs       int  `json:"sharingAlertIps"`
	SharingAlertProviders int  `json:"sharingAlertProviders"`
	SharingCloseIPs       int  `json:"sharingCloseIps"`
	SharingCloseProviders int  `json:"sharingCloseProviders"`
	SharingCloseHours     int  `json:"sharingCloseHours"`
	SharingMaxReopen      int  `json:"sharingMaxReopen"`
	SharingWindowMinutes  int  `json:"sharingWindowMinutes"`

	// MAC scan (Phase 3)
	MacScanEnabled bool `json:"macScanEnabled"`
	MacScanLimit   int  `json:"macScanLimit"`
	MacScanWindowS int  `json:"macScanWindowSeconds"`
	MacScanBanMin  int  `json:"macScanBanMinutes"`

	// Smart detection (Phase 4)
	SmartMode string `json:"smartMode"`

	// Network type (Phase 5)
	BlockVPN        bool `json:"blockVpn"`
	BlockTor        bool `json:"blockTor"`
	BlockDatacenter bool `json:"blockDatacenter"`

	// ASN allow / deny (Phase 5) — numbers or AS12345 strings
	AsnAllow []string `json:"asnAllow"`
	AsnDeny  []string `json:"asnDeny"`

	// Direct IP deny (Phase 4)
	DenyDirectIP bool `json:"denyDirectIp"`

	// Scan traps (Phase 1 seeds; edge apply later)
	ScanTrapEnabled bool `json:"scanTrapEnabled"`
	ScanTrapBanMin  int  `json:"scanTrapBanMinutes"`

	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
}

// ShieldLayerChip is one of the five always-on status boxes on Overview.
type ShieldLayerChip struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	State  string `json:"state"` // ok | warn | off | pending
	Detail string `json:"detail"`
	Source string `json:"source,omitempty"`
}

// ShieldOverview is the Overview payload for the Shield tab.
type ShieldOverview struct {
	SiteID   int64             `json:"siteId"`
	Domain   string            `json:"domain"`
	Settings ShieldSettings    `json:"settings"`
	Layers   []ShieldLayerChip `json:"layers"`
	Edges    []ShieldEdgeBrief `json:"edges"`
	Notes    []string          `json:"notes,omitempty"`
	// Addon is the site's Proxy Shield add-on license, when the panel bills it.
	Addon *ShieldAddonState `json:"addon,omitempty"`
}

// ShieldAddonState tells the UI whether Shield may be turned on for a site.
type ShieldAddonState struct {
	Licensed  bool       `json:"licensed"`
	LicenseID int64      `json:"licenseId,omitempty"`
	Status    string     `json:"status,omitempty"`
	Period    string     `json:"period,omitempty"`
	EndsAt    *time.Time `json:"endsAt,omitempty"`
}

// ShieldEdgeBrief summarizes assigned edges for Overview.
type ShieldEdgeBrief struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	L4Status string `json:"l4Status,omitempty"`
	L7Status string `json:"l7Status,omitempty"`
}

// ShieldSettingsStore persists per-site Proxy Shield settings.
type ShieldSettingsStore interface {
	EnsureSchema(ctx context.Context) error
	Get(ctx context.Context, siteID int64) (ShieldSettings, error)
	Upsert(ctx context.Context, siteID int64, settings ShieldSettings) (ShieldSettings, error)
}

type shieldSettingsStore struct {
	db *sql.DB
}

func NewShieldSettingsStore(db *sql.DB) ShieldSettingsStore {
	return &shieldSettingsStore{db: db}
}

// DefaultShieldSettings returns deck-aligned defaults (panel-first).
func DefaultShieldSettings() ShieldSettings {
	return ShieldSettings{
		Tier:                  ShieldTierFull,
		AttackMode:            ShieldAttackModeAuto,
		AttackThresholdRPM:    3000,
		AttackMultiple:        5,
		ServiceType:           ShieldServiceGeneral,
		Enabled:               false,
		Profile:               ShieldProfileXtream,
		WhitelistOnly:         false,
		MaintenanceMode:       false,
		MaintenanceMessage:    "Service temporarily unavailable. Please try again later.",
		APILimitPerIPMinute:   120,
		ConcurrentStreamsIP:   3,
		ConcurrentStreamsUser: 3,
		AutoBanHits:           30,
		AutoBanWindowMin:      5,
		AutoBanDurationMin:    60,
		SharingEnabled:        true,
		SharingAlertIPs:       3,
		SharingAlertProviders: 2,
		SharingCloseIPs:       5,
		SharingCloseProviders: 3,
		SharingCloseHours:     24,
		SharingMaxReopen:      2,
		SharingWindowMinutes:  60,
		MacScanEnabled:        true,
		MacScanLimit:          10,
		MacScanWindowS:        60,
		MacScanBanMin:         120,
		SmartMode:             ShieldSmartModeOff,
		BlockVPN:              false,
		BlockTor:              false,
		BlockDatacenter:       false,
		AsnAllow:              []string{},
		AsnDeny:               []string{},
		DenyDirectIP:          false,
		ScanTrapEnabled:       false,
		ScanTrapBanMin:        120,
	}
}

func (store *shieldSettingsStore) EnsureSchema(ctx context.Context) error {
	_, err := store.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS shield_settings (
			site_id BIGINT NOT NULL,
			settings_json JSON NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			PRIMARY KEY (site_id),
			CONSTRAINT shield_settings_site_fk
				FOREIGN KEY (site_id) REFERENCES sites (id)
				ON DELETE CASCADE ON UPDATE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`)
	if err != nil {
		return err
	}
	return store.migrateAddonFields(ctx)
}

// shieldAddonMigrated lists sites whose stored settings migrateAddonFields
// rewrote at startup; their edges still hold the old document.
var (
	shieldAddonMigratedMu sync.Mutex
	shieldAddonMigrated   []int64
)

// TakeShieldAddonMigratedSites returns (once) the sites migrated at startup,
// so the API can push their Shield config to the edges again.
func TakeShieldAddonMigratedSites() []int64 {
	shieldAddonMigratedMu.Lock()
	defer shieldAddonMigratedMu.Unlock()
	out := shieldAddonMigrated
	shieldAddonMigrated = nil
	return out
}

// migrateAddonFields gives rows saved before Shield became an opt-in add-on
// an explicit enabled / profile. Rows that predate serviceType (they were made
// for Xtream panels) or say "streaming" keep Shield on; general, website and
// api sites get it off, which leaves their general request rules unchanged.
func (store *shieldSettingsStore) migrateAddonFields(ctx context.Context) error {
	rows, err := store.db.QueryContext(ctx, `
		SELECT site_id, settings_json FROM shield_settings
		WHERE JSON_EXTRACT(settings_json, '$.enabled') IS NULL`)
	if err != nil {
		return err
	}
	type pending struct {
		siteID int64
		raw    []byte
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.siteID, &p.raw); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var migrated []int64
	for _, p := range todo {
		doc := map[string]any{}
		if err := json.Unmarshal(p.raw, &doc); err != nil {
			continue
		}
		st, _ := doc["serviceType"].(string)
		st = strings.ToLower(strings.TrimSpace(st))
		doc["enabled"] = st == "" || st == ShieldServiceStreaming
		doc["profile"] = ShieldProfileXtream
		raw, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		if _, err := store.db.ExecContext(ctx, `
			UPDATE shield_settings SET settings_json = ?
			WHERE site_id = ? AND JSON_EXTRACT(settings_json, '$.enabled') IS NULL`,
			string(raw), p.siteID); err != nil {
			return err
		}
		migrated = append(migrated, p.siteID)
	}
	if len(migrated) > 0 {
		shieldAddonMigratedMu.Lock()
		shieldAddonMigrated = append(shieldAddonMigrated, migrated...)
		shieldAddonMigratedMu.Unlock()
	}
	return nil
}

func (store *shieldSettingsStore) Get(ctx context.Context, siteID int64) (ShieldSettings, error) {
	defaults := DefaultShieldSettings()
	if siteID <= 0 {
		return defaults, fmt.Errorf("invalid site id")
	}
	var raw []byte
	var updatedAt time.Time
	err := store.db.QueryRowContext(ctx, `
		SELECT settings_json, updated_at FROM shield_settings WHERE site_id = ?`, siteID).Scan(&raw, &updatedAt)
	if err == sql.ErrNoRows {
		return defaults, nil
	}
	if err != nil {
		return defaults, err
	}
	settings, err := decodeShieldSettings(raw)
	if err != nil {
		return defaults, err
	}
	settings.UpdatedAt = &updatedAt
	return settings, nil
}

func (store *shieldSettingsStore) Upsert(ctx context.Context, siteID int64, settings ShieldSettings) (ShieldSettings, error) {
	if siteID <= 0 {
		return ShieldSettings{}, fmt.Errorf("invalid site id")
	}
	normalized := NormalizeShieldSettings(settings)
	raw, err := json.Marshal(normalized)
	if err != nil {
		return ShieldSettings{}, err
	}
	_, err = store.db.ExecContext(ctx, `
		INSERT INTO shield_settings (site_id, settings_json)
		VALUES (?, ?)
		ON DUPLICATE KEY UPDATE settings_json = VALUES(settings_json)`, siteID, string(raw))
	if err != nil {
		return ShieldSettings{}, err
	}
	return store.Get(ctx, siteID)
}

func decodeShieldSettings(raw []byte) (ShieldSettings, error) {
	out := DefaultShieldSettings()
	if len(raw) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return DefaultShieldSettings(), err
	}
	return NormalizeShieldSettings(out), nil
}

// NormalizeShieldSettings clamps enums and numeric ranges.
func NormalizeShieldSettings(in ShieldSettings) ShieldSettings {
	out := in
	switch strings.ToLower(strings.TrimSpace(out.Tier)) {
	case ShieldTierLimited:
		out.Tier = ShieldTierLimited
	default:
		out.Tier = ShieldTierFull
	}
	switch st := strings.ToLower(strings.TrimSpace(out.ServiceType)); st {
	case ShieldServiceWebsite, ShieldServiceAPI, ShieldServiceStreaming:
		out.ServiceType = st
	default:
		out.ServiceType = ShieldServiceGeneral
	}
	switch strings.ToLower(strings.TrimSpace(out.AttackMode)) {
	case ShieldAttackModeOff, ShieldAttackModeAlways:
		out.AttackMode = strings.ToLower(strings.TrimSpace(out.AttackMode))
	default:
		out.AttackMode = ShieldAttackModeAuto
	}
	switch strings.ToLower(strings.TrimSpace(out.SmartMode)) {
	case ShieldSmartModeMonitor, ShieldSmartModeOn:
		out.SmartMode = strings.ToLower(strings.TrimSpace(out.SmartMode))
	default:
		out.SmartMode = ShieldSmartModeOff
	}
	// Only one profile exists today.
	out.Profile = ShieldProfileXtream
	if out.AttackThresholdRPM < 100 {
		out.AttackThresholdRPM = 100
	}
	if out.AttackMultiple < 1 {
		out.AttackMultiple = 1
	}
	if out.APILimitPerIPMinute < 1 {
		out.APILimitPerIPMinute = 120
	}
	if out.ConcurrentStreamsIP < 0 {
		out.ConcurrentStreamsIP = 0
	}
	if out.ConcurrentStreamsUser < 0 {
		out.ConcurrentStreamsUser = 0
	}
	if out.AutoBanHits < 1 {
		out.AutoBanHits = 30
	}
	if out.AutoBanWindowMin < 1 {
		out.AutoBanWindowMin = 5
	}
	if out.AutoBanDurationMin < 1 {
		out.AutoBanDurationMin = 60
	}
	if out.SharingAlertIPs < 1 {
		out.SharingAlertIPs = 3
	}
	if out.SharingCloseIPs < 1 {
		out.SharingCloseIPs = 5
	}
	if out.SharingCloseHours < 1 {
		out.SharingCloseHours = 24
	}
	if out.SharingWindowMinutes < 1 {
		out.SharingWindowMinutes = 60
	}
	if out.ScanTrapBanMin < 1 {
		out.ScanTrapBanMin = 120
	}
	if strings.TrimSpace(out.MaintenanceMessage) == "" {
		out.MaintenanceMessage = DefaultShieldSettings().MaintenanceMessage
	}
	out.AsnAllow = normalizeStringList(out.AsnAllow)
	out.AsnDeny = normalizeStringList(out.AsnDeny)
	out.UpdatedAt = nil
	return out
}
