package detection

import (
	"testing"

	"github.com/edr-platform/server/internal/behavioral"
)

// 画面の「逸脱感度」が実際に保存されるアラートの severity に出る。
//
// behavioral 側で感度を severity に写しても、**アラートの組み立てがそれを
// 読まなければ画面の設定はまた効きません**。以前はここが 4 固定で、
// behavioral がどんな値を返しても捨てられていました。所有権が移ったのに
// 後段の結線が移らない事故は、このリポジトリで何度も起きています。
func TestBaselineAlertCarriesTheConfiguredSeverity(t *testing.T) {
	for _, sensitivity := range []string{"low", "medium", "high", "critical"} {
		e := behavioral.NewEngine(nil)
		cfg := behavioral.DefaultConfig()
		cfg.DeviationSensitivity = sensitivity
		e.SetConfig(cfg)

		// behavioral が感度から決めた値。これがそのまま出るはず。
		anom := &behavioral.AnomalyEvent{
			Detail:        "未知のプロセスが不審な場所から実行: dropper",
			AlertSeverity: severityForSensitivity(t, sensitivity),
		}

		alert := buildBaselineAlert(anom, "agent-1", "host-1", "linux", "dropper", nil)

		if alert.Severity != anom.AlertSeverity {
			t.Errorf("感度 %s: アラートの severity が %d でした（behavioral は %d を渡しています）。"+
				"画面の感度が捨てられています", sensitivity, alert.Severity, anom.AlertSeverity)
		}
		if alert.Source != AlertSourceBaseline {
			t.Errorf("感度 %s: source が %q でした", sensitivity, alert.Source)
		}
		if alert.Description != anom.Detail {
			t.Errorf("感度 %s: 説明文が behavioral の Detail と違います", sensitivity)
		}
	}
}

// severityForSensitivity は behavioral が感度から決める severity を、
// 公開 API 経由で取り出します。detection 側に写した定数を置くと、
// 二重管理になって片方だけずれます。
func severityForSensitivity(t *testing.T, sensitivity string) int {
	t.Helper()
	e := behavioral.NewEngine(nil)
	cfg := behavioral.DefaultConfig()
	cfg.DeviationSensitivity = sensitivity
	cfg.ConfidenceThreshold = 0
	e.SetConfig(cfg)
	got := e.SeverityForCurrentSensitivity()
	if got < 1 {
		t.Fatalf("感度 %s の severity が %d です", sensitivity, got)
	}
	return got
}

// 逸脱アラートは単独で自動隔離帯に届かない。
//
// 未知プロセスは「この端末では初めて見た」という弱い信号です。
func TestBaselineAlertStaysBelowAutoIsolate(t *testing.T) {
	const autoIsolateMinSeverity = 9
	for _, sensitivity := range []string{"low", "medium", "high", "critical"} {
		sev := severityForSensitivity(t, sensitivity)
		alert := buildBaselineAlert(&behavioral.AnomalyEvent{AlertSeverity: sev},
			"agent-1", "host-1", "linux", "dropper", nil)
		if alert.Severity >= autoIsolateMinSeverity {
			t.Errorf("感度 %s のアラート severity が %d です。未知プロセス 1 件で"+
				"端末が自動隔離されます（閾値 %d）", sensitivity, alert.Severity, autoIsolateMinSeverity)
		}
	}
}
