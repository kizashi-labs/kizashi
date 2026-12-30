package detection

import (
	"sort"
	"strings"
)

// TechniqueSignal は相関ケースに現れた MITRE 技術 1 つと、その技術で鳴った
// アラートの**最大の重大度**。
//
// 相関インシデントの重大度は、この組から決める（CorrelationSeverity）。
// 技術の**数**だけでは決めない —— P4-31 参照。
type TechniqueSignal struct {
	Technique   string
	MaxSeverity int
}

// lateStageTactics は「侵入の後で、目的に近い段階」の戦術。
//
// 実行・永続化・防御回避・探索は、正規の運用（cron・SSM・パッケージ更新・
// docker build）が日常的に出す。**ここに挙げた段階が鳴っていることが、
// 鎖が「進んでいる」ことの印になる**（資格情報の取得 → 横展開 → 収集 →
// 持ち出し／破壊）。
var lateStageTactics = map[string]bool{
	"credential-access": true,
	"lateral-movement":  true,
	"collection":        true,
	"exfiltration":      true,
	"impact":            true,
}

const (
	// correlationSeverityFloor は相関インシデントの重大度の下限。
	// 3 件以上が束ねられているという事実自体は残すので、構成アラートが
	// 全部低くても「低」の帯（4 以下）には落とさない。
	correlationSeverityFloor = 5
	// correlationSeverityUnknown は構成アラートの重大度が 1 つも分からない
	// ときの値（旧実装の技術 1 つと同じ 7）。分からないものを 5 へ下げると、
	// 古い経路から来た重大事案が自動クローズの対象に入り得る。
	correlationSeverityUnknown = 7
	// chainMinSeverity は、鎖の段階を数えるときに入れるアラートの重大度の下限。
	// 「低」（4 以下）のアラートは単独では誰も見ない信号なので、それが
	// 戦術を 1 つ足しただけで鎖が伸びたことにはしない。
	chainMinSeverity = 5
)

// CorrelationSeverityBasis は重大度を決めた根拠。説明欄に書き、試験で読む。
type CorrelationSeverityBasis struct {
	Peak        int      // 構成アラートの最大の重大度（0 = 不明）
	Tactics     []string // 数えた戦術（chainMinSeverity 以上の技術から）
	LateTactics []string // そのうち後段の戦術
	Bonus       int      // 鎖が進んでいることによる加点（0〜2）
	Severity    int
}

// CorrelationSeverity は相関ケースの重大度を、**構成アラートの最大の重大度**を
// 基準にし、**鎖が後段まで進んでいるときだけ**最大 2 段引き上げて決める。
//
// ★**旧実装は `6 + 技術の数`（上限 10）だった。**
//
// 技術 3 つで 9 になり、9-10 は `StaleIncidentCloser` が閉じない
// （`INCIDENT_AUTO_CLOSE_MAX_SEVERITY=8`）。つまり「自動で閉じる」と
// 「永久に開いたまま」の境目が、窓に現れた技術 1 つの差で決まっていた。
// 検証 EC2 の実測 (2026-12-08、開いている相関インシデント 768 件):
//
//	重大度 9-10 が 616 件。そのうち構成アラートの最大が 7 以下のものが 260 件
//	（最大 6 のアラートしか無いのに 9 のもの 65 件 —— cron の実行・
//	 T1059・T1565.001 の 3 つが毎回そろうだけの組が 51 件）
//
// **相関は信号を束ねるが、信号の強さを作り出さない。** 弱いアラートが
// 3 種類鳴ったことは、強いアラートが 1 つ鳴ったことより重くはない。
// 重くなるのは、資格情報 → 横展開 → 持ち出しのように**段階が進んでいる**
// ときだけである。
//
// 加点:
//
//	+1  数えた戦術が 3 つ以上、かつ後段の戦術を 1 つ以上含む
//	+2  数えた戦術が 4 つ以上、かつ後段の戦術を 2 つ以上含む
//
// 結果は [correlationSeverityFloor, 10] に収める。
func CorrelationSeverity(signals []TechniqueSignal) CorrelationSeverityBasis {
	var b CorrelationSeverityBasis
	tactics := map[string]bool{}
	for _, s := range signals {
		if s.MaxSeverity > b.Peak {
			b.Peak = s.MaxSeverity
		}
		if s.MaxSeverity < chainMinSeverity {
			continue
		}
		if tac := tacticForTechnique(s.Technique); tac != "" {
			tactics[tac] = true
		}
	}
	for tac := range tactics {
		b.Tactics = append(b.Tactics, tac)
		if lateStageTactics[tac] {
			b.LateTactics = append(b.LateTactics, tac)
		}
	}
	sort.Strings(b.Tactics)
	sort.Strings(b.LateTactics)

	switch {
	case len(b.Tactics) >= 4 && len(b.LateTactics) >= 2:
		b.Bonus = 2
	case len(b.Tactics) >= 3 && len(b.LateTactics) >= 1:
		b.Bonus = 1
	}

	base := b.Peak
	if base <= 0 {
		base = correlationSeverityUnknown
	}
	b.Severity = base + b.Bonus
	if b.Severity > 10 {
		b.Severity = 10
	}
	if b.Severity < correlationSeverityFloor {
		b.Severity = correlationSeverityFloor
	}
	return b
}

// techniquesOf は signals の技術を、空を除いて並べて返す（題名用）。
func techniquesOf(signals []TechniqueSignal) []string {
	out := make([]string, 0, len(signals))
	for _, s := range signals {
		if strings.TrimSpace(s.Technique) != "" {
			out = append(out, s.Technique)
		}
	}
	return sortedNonEmpty(out)
}

// MergeTechniqueSignals は「技術:重大度」の組（同じ技術が何度も現れてよい）を
// 技術ごとの最大の重大度へまとめる。
//
// 窓の問い合わせは `array_agg(DISTINCT 技術 || ':' || 重大度)` で返すので、
// 技術 × 重大度の種類の数しか行が来ない（アラートの件数には比例しない）。
// 形の崩れた組は重大度 0（不明）として技術だけ残す。
func MergeTechniqueSignals(pairs []string) []TechniqueSignal {
	max := map[string]int{}
	for _, p := range pairs {
		tech, sevStr, _ := strings.Cut(p, ":")
		tech = strings.TrimSpace(tech)
		if tech == "" {
			continue
		}
		sev := 0
		for _, c := range sevStr {
			if c < '0' || c > '9' {
				sev = 0
				break
			}
			sev = sev*10 + int(c-'0')
		}
		if cur, ok := max[tech]; !ok || sev > cur {
			max[tech] = sev
		}
	}
	out := make([]TechniqueSignal, 0, len(max))
	for t, s := range max {
		out = append(out, TechniqueSignal{Technique: t, MaxSeverity: s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Technique < out[j].Technique })
	return out
}
