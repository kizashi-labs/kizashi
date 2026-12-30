package detection

import (
	"strings"
	"testing"
)

// sig は "T1059:7" の形の組から TechniqueSignal を作る（試験用）。
func sig(pairs ...string) []TechniqueSignal { return MergeTechniqueSignals(pairs) }

// seedSeverity は cmd/seed の severityToInt と同じ写像（critical=9, high=7,
// medium=5, low=3）。シナリオの重大度ラベルをそのまま数値へ写すため。
func seedSeverity(label string) int {
	switch label {
	case "critical":
		return 9
	case "high":
		return 7
	case "medium":
		return 5
	case "low":
		return 3
	}
	return 5
}

// ★**本物の攻撃シナリオを下げすぎないこと。**
//
// 旧式（`6 + 技術数`）を「構成アラートの最大 ＋ 鎖が後段まで進んだときの
// 加点」へ替えると、多くの相関インシデントの重大度が下がる（検証 EC2 の
// 実測で、開いている 9-10 が 616 → 377）。**下がって良いのは、弱い信号が
// 束になっただけのもの**であり、資格情報 → 横展開 → 持ち出しのような
// 鎖が 9 未満（＝90 日で自動クローズの対象）に落ちてはならない。
//
// シナリオは `cmd/seed` の ransomware / apt と同じ技術と重大度ラベル。
// seed は 1 端末に 1 件ずつ散らして置くので相関は立たないが、**1 台に
// 起きたとき**の重大度をここで固定する。
func TestCorrelationSeverity_RealAttackScenariosStayCritical(t *testing.T) {
	scenarios := []struct {
		name  string
		steps [][2]string // {技術, 重大度ラベル}
		want  int         // 下限
	}{
		{"ransomware (cmd/seed --scenario=ransomware)", [][2]string{
			{"T1566.001", "medium"}, {"T1059.005", "high"}, {"T1059.001", "high"},
			{"T1003.001", "critical"}, {"T1570", "critical"}, {"T1490", "critical"},
			{"T1486", "critical"}, {"T1071.001", "critical"}, {"T1041", "high"},
			{"T1562.004", "high"},
		}, 10},
		{"apt (cmd/seed --scenario=apt)", [][2]string{
			{"T1566.002", "low"}, {"T1546.003", "medium"}, {"T1547.001", "medium"},
			{"T1018", "medium"}, {"T1558.003", "high"}, {"T1003.006", "critical"},
			{"T1558.001", "critical"}, {"T1071.004", "high"}, {"T1074.001", "high"},
			{"T1048.003", "high"},
		}, 10},
		// どの検知器も「高」(7) までしか出さなかった鎖。**最も下がりやすい形**。
		// 資格情報 → 横展開 → 持ち出しが揃っていれば、それだけで 9 にする。
		{"資格情報→横展開→持ち出し（全部 high）", [][2]string{
			{"T1059.001", "high"}, {"T1003.001", "high"}, {"T1021.002", "high"},
			{"T1048.003", "high"},
		}, 9},
		// 4 戦術に届かない短い鎖でも、critical が 1 つあれば 9 以上。
		{"LSASS ダンプ → PsExec（critical 1 つ）", [][2]string{
			{"T1003.001", "critical"}, {"T1570", "high"}, {"T1059.001", "medium"},
		}, 10},
		// 単独でも critical のアラートは、相関で薄めない。
		{"ランサムウェアの暗号化だけ（critical）", [][2]string{
			{"T1486", "critical"},
		}, 9},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			var signals []TechniqueSignal
			for _, st := range sc.steps {
				signals = append(signals, TechniqueSignal{Technique: st[0], MaxSeverity: seedSeverity(st[1])})
			}
			b := CorrelationSeverity(signals)
			if b.Severity < sc.want {
				t.Errorf("重大度 %d、want >= %d（最大 %d・戦術 %v・後段 %v・加点 %d）。"+
					"本物の攻撃が 9 未満だと StaleIncidentCloser が 90 日で閉じる",
					b.Severity, sc.want, b.Peak, b.Tactics, b.LateTactics, b.Bonus)
			}
		})
	}
}

// ★**弱い信号の束は 9 にしない。** 検証 EC2 で実測した形（2026-12-08）。
//
// 旧式では技術 3 つで 9 になり、自動クローズの対象から永久に外れていた。
func TestCorrelationSeverity_MeasuredNoiseIsAutoClosable(t *testing.T) {
	cases := []struct {
		name    string
		signals []TechniqueSignal
		max     int
	}{
		// 開いている相関インシデントのうち 51 件がこの組だけ（旧式で 9）。
		// cron の実行と、それが書くファイルの変更が毎回そろうだけ。
		{"cron + T1059 + T1565.001（最大 6）", sig("T1053.003:6", "T1059:6", "T1565.001:5"), 6},
		// 実行・権限昇格・C2 は鳴りやすい前段。後段が無いので加点しない。
		{"実行 + 権限昇格 + C2（最大 7・後段なし）", sig("T1059:7", "T1055:7", "T1071:6"), 7},
		// 「低」(4 以下) のアラートが戦術を足しても、鎖が伸びたことにしない。
		{"後段が低い重大度のアラートだけ", sig("T1059:7", "T1003:4", "T1021.002:3", "T1048:4"), 7},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := CorrelationSeverity(c.signals)
			if b.Severity > c.max {
				t.Errorf("重大度 %d、want <= %d（最大 %d・戦術 %v・後段 %v・加点 %d）",
					b.Severity, c.max, b.Peak, b.Tactics, b.LateTactics, b.Bonus)
			}
		})
	}
}

// 構成アラートより下げない・10 を超えない・下限 5・不明なら 7。
func TestCorrelationSeverity_Bounds(t *testing.T) {
	if got := CorrelationSeverity(sig("T1059:10", "T1003:9", "T1021:9", "T1048:9", "T1486:9")).Severity; got != 10 {
		t.Errorf("上限: got %d, want 10", got)
	}
	if got := CorrelationSeverity(sig("T1059:2", "T1082:1")).Severity; got != correlationSeverityFloor {
		t.Errorf("下限: got %d, want %d", got, correlationSeverityFloor)
	}
	if got := CorrelationSeverity(sig("T1059:0", "T1082:0")).Severity; got != correlationSeverityUnknown {
		t.Errorf("重大度不明: got %d, want %d", got, correlationSeverityUnknown)
	}
	for _, peak := range []int{5, 6, 7, 8, 9, 10} {
		s := TechniqueSignal{Technique: "T1082", MaxSeverity: peak}
		if got := CorrelationSeverity([]TechniqueSignal{s}).Severity; got < peak {
			t.Errorf("構成アラートの最大 %d より低い %d になった。相関は信号を薄めない", peak, got)
		}
	}
}

// 信号を足して重大度が下がることはない（吸収のたびに引き上げだけ行う
// EscalateCorrelationIncident と同じ向き）。
func TestCorrelationSeverity_AddingSignalNeverLowers(t *testing.T) {
	base := sig("T1059:7", "T1003.001:7")
	before := CorrelationSeverity(base).Severity
	for _, extra := range []string{"T1021.002:7", "T1048:3", "T1082:9", "T1486:5", "T9999:8"} {
		after := CorrelationSeverity(append(append([]TechniqueSignal{}, base...), sig(extra)...)).Severity
		if after < before {
			t.Errorf("%s を足したら %d → %d に下がった", extra, before, after)
		}
	}
}

func TestMergeTechniqueSignals(t *testing.T) {
	got := MergeTechniqueSignals([]string{"T1059:5", "T1059:8", "T1003:3", "bad", ":7", "T1021:x"})
	want := map[string]int{"T1059": 8, "T1003": 3, "bad": 0, "T1021": 0}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, s := range got {
		if want[s.Technique] != s.MaxSeverity {
			t.Errorf("%s: got %d, want %d", s.Technique, s.MaxSeverity, want[s.Technique])
		}
	}
}

// 説明欄に根拠が書かれること。画面の重大度が旧式より下がるので、
// 「なぜこの値か」が読めないと取りこぼしと区別がつかない。
func TestBuildCorrelationIncidentContent_DescribesSeverityBasis(t *testing.T) {
	_, desc, sev := BuildCorrelationIncidentContent("h",
		sig("T1059.001:7", "T1003.001:7", "T1021.002:7", "T1048.003:7"), 9)
	if sev != 9 {
		t.Fatalf("sev = %d, want 9", sev)
	}
	for _, w := range []string{"重大度 9 の根拠", "構成アラートの最大 7", "+2", "lateral-movement"} {
		if !strings.Contains(desc, w) {
			t.Errorf("説明に %q が無い: %s", w, desc)
		}
	}
}
