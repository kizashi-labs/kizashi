package isolation

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// SwitchReader reads the operator's switch from wherever it is stored.
// known は「読めたか」。読めなかったときに false を返してはならない。
type SwitchReader interface {
	AutoResponseEnabled(ctx context.Context) (enabled bool, known bool)
}

// NewCachedSwitch turns a SwitchReader into the func Config.UnattendedSwitch
// wants, reading at most once per ttl.
//
// ★A cache is needed because this is consulted on the isolation path, which
// runs inside detection. A query per decision would put the database in the way
// of a response; a stale answer for a few seconds does not, because the
// deployment's own default (AUTO_RESPONSE_ENABLED) still bounds what can
// happen.
//
// ★★A failed read keeps the LAST KNOWN answer, and if nothing was ever read,
// reports unknown — which leaves the deployment default in force. It never
// reports "disabled" because of an error: the caller gates endpoint isolation
// on this, and a database blink would otherwise stop protection silently. The
// failure is logged once per ttl rather than per decision, so a long outage
// does not drown the log (and the line says the switch is being ignored, not
// that it is off).
func NewCachedSwitch(r SwitchReader, ttl time.Duration) func() (bool, bool) {
	if r == nil {
		return nil
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	var (
		mu        sync.Mutex
		checked   time.Time
		enabled   bool
		known     bool
		lastWarn  time.Time
		warnEvery = ttl
	)
	return func() (bool, bool) {
		mu.Lock()
		defer mu.Unlock()
		if !checked.IsZero() && time.Since(checked) < ttl {
			return enabled, known
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		e, ok := r.AutoResponseEnabled(ctx)
		checked = time.Now()
		if ok {
			enabled, known = e, true
			return enabled, known
		}
		// 読めなかった。前に読めた値を保つ（無ければ「不明」）。
		if time.Since(lastWarn) >= warnEvery {
			lastWarn = time.Now()
			slog.Warn("自動応答のスイッチ（settings.auto_response_enabled）を読めません。"+
				"配備の既定のまま続けます（off とは解釈しません）",
				"前に読めた値", known, "そのときの設定", enabled)
		}
		return enabled, known
	}
}
