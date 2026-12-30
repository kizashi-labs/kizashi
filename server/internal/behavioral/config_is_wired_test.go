package behavioral

import (
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// 信頼度は量と広さの低い方。
//
// イベント数だけで決めていたころは、30 日設定なら 72,000 件で 100% に張り付き
// ました。**1 日で 400 万件を出す端末が初日から「信頼度 100%」**になり、
// 学習期間のうち 1 日しか見ていないベースラインの上で「見たことのない
// プロセス」を判定していました。
func TestBaselineConfidenceUsesTheNarrowerOfVolumeAndCoverage(t *testing.T) {
	const days = 30
	const target = int64(days) * 24 * baselineTargetEventsPerHour // 72,000

	cases := []struct {
		name       string
		dataPoints int64
		activeDays int
		want       int
		why        string
	}{
		{"1日に大量", 4_000_000, 1, 3, "量は満たすが 30 日のうち 1 日しか見ていない"},
		{"毎日たっぷり", target * 2, days, 100, "量も広さも満たす"},
		{"毎日ぽつぽつ", target / 4, days, 25, "毎日見えているが量が足りない"},
		{"半分の期間で量は十分", target, days / 2, 50, "広さが半分"},
		{"何も無い", 0, 0, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := BaselineConfidence(c.dataPoints, c.activeDays, days)
			if got != c.want {
				t.Errorf("信頼度 %d%%（期待 %d%%）: %s", got, c.want, c.why)
			}
		})
	}

	// 量だけで決めていた昔の式との差。ここが同じ値を返すなら、広さを
	// 見ていないということです。
	if BaselineConfidence(4_000_000, 1, days) >= 100 {
		t.Error("1 日ぶんのイベントで信頼度が満点になっています。量だけで決めています")
	}
}

// 逸脱感度から来る severity は自動隔離帯に届かない。
//
// 未知プロセスは「この端末では初めて見た」という弱い信号で、単独で端末を
// 隔離してはいけません（detection の anomalyMaxSeverity と同じ考え方）。
func TestDeviationSeverityStaysBelowAutoIsolate(t *testing.T) {
	const autoIsolateMinSeverity = 9

	for _, s := range []string{"low", "medium", "high", "critical", "", "でたらめ"} {
		got := deviationSeverity(s)
		if got < 1 {
			t.Errorf("感度 %q の severity が %d です。1 未満は保存できません", s, got)
		}
		if got >= autoIsolateMinSeverity {
			t.Errorf("感度 %q の severity が %d です。未知プロセス 1 件で端末が"+
				"自動隔離されます（閾値 %d）", s, got, autoIsolateMinSeverity)
		}
	}

	// 感度を上げたら上がること。同じ値を返すなら、設定は名前だけです。
	if deviationSeverity("low") >= deviationSeverity("critical") {
		t.Error("感度を上げても severity が上がりません")
	}
	if deviationSeverity("medium") != 4 {
		t.Errorf("既定(medium)の severity が %d です。以前の固定値 4 から"+
			"変わっており、既存アラートの重みが動きます", deviationSeverity("medium"))
	}
}

// 画面で保存した設定が CheckProcessAnomaly に効く。
//
// **以前はどれも効いていませんでした。**「逸脱時自動アラート」を切っても鳴り、
// 信頼度閾値は誰も読まず、感度は severity 4 固定でした。
func TestCheckProcessAnomalyRespectsTheSavedConfig(t *testing.T) {
	const agentID = "11111111-1111-1111-1111-111111111111"

	// 発火する条件をひととおり満たしたベースライン。
	newEngine := func(confidence int, cfg store.BaselineConfig) *Engine {
		e := &Engine{
			baselines: map[string]*AgentBaseline{
				agentID: {
					AgentID:   agentID,
					UpdatedAt: time.Now(),
					TypicalProcesses: map[string]float64{
						"sshd": 1, "cron": 1, "bash": 1, "systemd": 1, "nginx": 1, "postgres": 1,
					},
					Confidence: confidence,
				},
			},
			cfg: cfg,
		}
		return e
	}

	base := DefaultConfig() // 信頼度閾値 0.85 / 自動アラート ON / 感度 medium

	t.Run("既定の設定なら発火する", func(t *testing.T) {
		e := newEngine(90, base)
		if got := e.CheckProcessAnomaly(agentID, "dropper", "/tmp/dropper"); got == nil {
			t.Fatal("発火しませんでした。以降の検査が意味を失います")
		}
	})

	t.Run("自動アラートを切ると発火しない", func(t *testing.T) {
		cfg := base
		cfg.AutoAlertOnDeviation = false
		e := newEngine(90, cfg)
		if got := e.CheckProcessAnomaly(agentID, "dropper", "/tmp/dropper"); got != nil {
			t.Errorf("「逸脱時自動アラート」を切ったのに発火しました: %s", got.Detail)
		}
	})

	t.Run("信頼度が閾値に届かないと発火しない", func(t *testing.T) {
		e := newEngine(50, base) // 閾値 85%
		if got := e.CheckProcessAnomaly(agentID, "dropper", "/tmp/dropper"); got != nil {
			t.Errorf("信頼度 50%% で閾値 85%% なのに発火しました: %s", got.Detail)
		}
	})

	t.Run("閾値を下げれば発火する", func(t *testing.T) {
		cfg := base
		cfg.ConfidenceThreshold = 0.4
		e := newEngine(50, cfg)
		if got := e.CheckProcessAnomaly(agentID, "dropper", "/tmp/dropper"); got == nil {
			t.Error("閾値を 40%% に下げたのに発火しません。閾値を読んでいません")
		}
	})

	t.Run("感度が severity に出る", func(t *testing.T) {
		for _, tc := range []struct{ sensitivity string }{{"low"}, {"medium"}, {"high"}, {"critical"}} {
			cfg := base
			cfg.DeviationSensitivity = tc.sensitivity
			e := newEngine(90, cfg)
			got := e.CheckProcessAnomaly(agentID, "dropper", "/tmp/dropper")
			if got == nil {
				t.Fatalf("感度 %s で発火しませんでした", tc.sensitivity)
			}
			if want := deviationSeverity(tc.sensitivity); got.AlertSeverity != want {
				t.Errorf("感度 %s の AlertSeverity が %d でした（期待 %d）",
					tc.sensitivity, got.AlertSeverity, want)
			}
		}
	})

	t.Run("システムパスからの実行は設定に関わらず発火しない", func(t *testing.T) {
		cfg := base
		cfg.DeviationSensitivity = "critical"
		cfg.ConfidenceThreshold = 0
		e := newEngine(100, cfg)
		if got := e.CheckProcessAnomaly(agentID, "chmod", "/usr/bin/chmod"); got != nil {
			t.Errorf("感度を最高にすると良性のシステムツールで鳴り始めます: %s", got.Detail)
		}
	})
}
