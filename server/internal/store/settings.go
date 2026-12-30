package store

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SettingsStore reads the global `settings` table. The table has no tenant
// column (key TEXT PRIMARY KEY) — this platform deploys one instance per
// customer, so the settings are the deployment's.
type SettingsStore struct {
	pool *pgxpool.Pool
}

func NewSettingsStore(db *DB) *SettingsStore {
	return &SettingsStore{pool: db.Pool()}
}

// SettingAutoResponseEnabled is the operator's switch for automatic response —
// the toggle on the settings screen, stored in the `settings` table.
//
// ★★It was written and never read. Measured on 2026-11-24 against main: the row
// is seeded by migration 001, the admin screen writes it through
// PUT /api/v1/settings, the server-side installer writes the same key into the
// endpoint's config.toml — and no Go code looked at any of them. The switch
// that actually stopped unattended isolation was the environment variable
// AUTO_RESPONSE_ENABLED, read once at start-up in cmd/api and cmd/detection.
//
// So an operator who turned "自動応答" off on the screen stopped nothing, and
// nothing said so. See debt ledger P5-41 and section 34 of
// docs/results/live-20261008-windows-file-actor-shelf-overflow.md.
const SettingAutoResponseEnabled = "auto_response_enabled"

// AutoResponseEnabled reads the operator's switch.
//
// ★The second return value is "could it be read", not a value. A failed read
// must NOT come back as false: the caller gates endpoint isolation on this, and
// "the database blinked" would then silently disable protection. The caller
// keeps the deployment's own default and logs the failure instead — the same
// rule as config.LoadPolicyModules (P5-40).
//
// A missing row is also reported as unknown rather than as false, for the same
// reason: the absence of a setting is not an instruction to stop protecting.
func (s *SettingsStore) AutoResponseEnabled(ctx context.Context) (enabled bool, known bool) {
	if s == nil || s.pool == nil {
		return false, false
	}
	var v string
	err := s.pool.QueryRow(ctx,
		`SELECT value FROM settings WHERE key = $1`, SettingAutoResponseEnabled).Scan(&v)
	if err != nil {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "false", "0", "no", "off":
		return false, true
	case "true", "1", "yes", "on":
		return true, true
	}
	// ★読めたが意味が取れない値。off と解釈しない（保護を止める方へ倒さない）。
	return false, false
}
