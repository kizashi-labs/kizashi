package detection

import (
	"testing"
	"time"
)

// AlertPipeline.isDuplicate is the sliding-window dedup that stops one ongoing
// condition (a discovery flood, a process-spawn burst) from emitting a duplicate
// alert on every event. It had no test (there was no alert_pipeline_test.go), so
// a regression that broke suppression — realert storms — or over-suppressed
// (missing a genuinely new alert) would go unnoticed. These lock its contract.

func TestAlertPipeline_IsDuplicate_SuppressesWithinWindow(t *testing.T) {
	p := NewAlertPipeline(nil, nil)
	const window = time.Minute

	// First sighting of a key is NOT a duplicate (must alert).
	if p.isDuplicate("agent-1|T1059", window) {
		t.Fatalf("first occurrence of a key must not be treated as duplicate")
	}
	// Immediate re-sighting within the window IS a duplicate (suppress).
	if !p.isDuplicate("agent-1|T1059", window) {
		t.Fatalf("second occurrence within the window must be suppressed as duplicate")
	}
	// A different key is independent — never suppressed by another key's sighting.
	if p.isDuplicate("agent-1|T1003", window) {
		t.Fatalf("a distinct key must not be suppressed by another key")
	}
	if p.isDuplicate("agent-2|T1059", window) {
		t.Fatalf("same technique on a different agent is a distinct key, must not be suppressed")
	}
}

func TestAlertPipeline_IsDuplicate_ReAlertsAfterWindow(t *testing.T) {
	p := NewAlertPipeline(nil, nil)

	// A zero-length window means every sighting is outside the previous one's
	// window, so the same key must always be allowed to re-alert (the escape hatch
	// that a too-short window never permanently silences a recurring real attack).
	if p.isDuplicate("k", 0) {
		t.Fatalf("first call must not be duplicate")
	}
	if p.isDuplicate("k", 0) {
		t.Fatalf("with a zero window, a subsequent sighting must re-alert, not be suppressed")
	}
}

// TestCorrelationEngine_ConfigValidation locks the detection.CorrelationEngine
// config guard (distinct from internal/correlation): an invalid threshold or
// window must fall back to safe defaults rather than disabling correlation
// (threshold < 1) or looking back zero time (window <= 0).
func TestCorrelationEngine_ConfigValidation(t *testing.T) {
	ce := NewCorrelationEngineWithConfig(nil, nil, 0, 0)
	if ce.threshold != 3 || ce.window != time.Hour {
		t.Errorf("invalid config should default to threshold=3 window=1h, got threshold=%d window=%s", ce.threshold, ce.window)
	}
	neg := NewCorrelationEngineWithConfig(nil, nil, -1, -time.Second)
	if neg.threshold != 3 || neg.window != time.Hour {
		t.Errorf("negative config should default, got threshold=%d window=%s", neg.threshold, neg.window)
	}
	ok := NewCorrelationEngineWithConfig(nil, nil, 5, 30*time.Minute)
	if ok.threshold != 5 || ok.window != 30*time.Minute {
		t.Errorf("valid config must be preserved, got threshold=%d window=%s", ok.threshold, ok.window)
	}
}

// ★ 改ざん所見は 5 分の重複排除で畳まない。**回数そのものが攻撃の証拠**である。
//
// 2026-09-24 の実機検証で、ウォッチドッグを 6 秒間隔で 3 回落としたところ、
// 3 件とも events_raw に届いていたのにアラートは 1 件だった (#1252)。
// 「偶発的な 1 回」と「12 秒に 3 回」が画面上で区別できなくなる。
func TestFoldsRepeats_TamperIsNeverFolded(t *testing.T) {
	if foldsRepeats(map[string]interface{}{"type": "tamper"}) {
		t.Fatal("改ざん所見を畳むと、繰り返しの攻撃が 1 件に見える")
	}
}

// それ以外は従来どおり畳む。畳まないと、同じ誤検知が 1 秒ごとに鳴る。
func TestFoldsRepeats_OtherTypesStillFold(t *testing.T) {
	for _, typ := range []string{"process", "network", "file", "dns", "registry", "auth", "log", ""} {
		if !foldsRepeats(map[string]interface{}{"type": typ}) {
			t.Errorf("type=%q は従来どおり畳むはず（外すとノイズが増える）", typ)
		}
	}
}

// type が無い・型が違うイベントは畳む側へ倒す。**外す対象を広げる方向に
// 誤ると画面が埋まる**ので、判別できないものは従来の挙動に残す。
func TestFoldsRepeats_UnknownShapeFolds(t *testing.T) {
	for _, ev := range []map[string]interface{}{
		{},
		{"type": 42},
		{"type": nil},
		nil,
	} {
		if !foldsRepeats(ev) {
			t.Errorf("判別できないイベント %v は畳むはず", ev)
		}
	}
}
