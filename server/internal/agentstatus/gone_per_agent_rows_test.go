package agentstatus_test

import (
	"fmt"
	"go/ast"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// **端末を 1 行ずつ並べる読み出しは、退役端末を並べないこと。**
//
// ★**これは `TestNoAgentsAggregateCountsGone` が意図的に見逃している型です。**
// あちらの規則は「選択リストに集約があり、`FROM` が `agents`。**JOIN は対象外**」
// で、理由は「JOIN があるなら数えているのは関係の方」。その判断は当時正しかった
// のですが、**別の壊れ方がその除外をすり抜けます**:
//
//	FROM agents a
//	LEFT JOIN (端末ごとの集計) ...     ← 数えているのは関係の方。でも
//	                                      **並ぶ行は端末 1 台ずつ**
//
// 数えているものが何であれ、**退役端末が 1 行として画面に出る。**
//
// 実測 (2026-11-22、検証 EC2。退役 6 台・稼働 4 台、退役端末に open 10,002 件):
//
//	agents_handler.RiskScores            端末リスク上位 20 が退役端末で埋まりうる
//	asset_criticality.scoreAllAgents     退役端末の重要度が上位に出る
//	asset_criticality_scorer.calculate   退役端末の重要度を**表に書き込む**
//	encryption.ListEndpointStatus        退役 6 台が "unknown"（非準拠）で並ぶ
//	encryption.GetStats                  ★分母。**全台暗号化でも 40%** と出る
//
// ★**「外せる位置に居る」は「外している」ではない。** `#2050` の走査ゲートの
// 注記に「端末ごとに GROUP BY して agents に継ぐ数え方も、端末の一覧を作る側で
// 退役を外せる位置に居る」と書いたが、**測ったら 4 件のうち 3 件が外していなかった**。
// 台帳は docs/debt/P4.md の P4-35。
//
// ★**正規表現では測れない。** 手元の走査は 3 回外した:
//
//	`status IN ('open',…)` に当たった      ← ★**アラート側**の絞り込み。端末を見ていない
//	`a.` + NotGoneSQL が見つからない       ← 別名と述語が別のリテラル
//	連結の途中の関数呼び出しで切れた        ← `+uebaNetworkCountSQL(plan)+`
//
// どれも `joinConcat`（定数を**値に展開**し、知らないものは `\x00` を残す）で消える。
// 1 つめは**別名に紐づけて**見ることで消える。

// perAgentRowLedger — 退役端末を並べてよい読み出し。
//
// **空であることが規則です。** 足すには理由を書くことになる —— 書けないなら、
// それは `agentstatus.NotGoneSQL` を足す合図である（`goneAggregates` と同じ作法）。
var perAgentRowLedger = map[string]string{}

// 走査で見つかる件数の下限。**この床が要る。**
//
// 判定が壊れて 1 件も挙がらなくなると、**違反 0 件で緑になる**（検査していない
// のに）。「0 件は緑ではない」。2026-11-22 の走査で 9 件。
const perAgentRowFloor = 4

var (
	// `FROM agents [AS] [別名]`。駆動表が agents のときだけ対象。
	drivingAgents = regexp.MustCompile(`(?is)FROM\s+agents\b\s*(?:AS\s+)?([a-z][a-z0-9_]*)?`)
	// 端末ごとの集計を継いでいるか。
	joinsPerAgent = regexp.MustCompile(`(?is)JOIN\s+[a-z_][a-z0-9_]*\s+(?:[a-z][a-z0-9_]*\s+)?ON[^)]{0,80}agent_id`)
	subPerAgent   = regexp.MustCompile(`(?is)SELECT\s+agent_id|agent_id,\s*COUNT`)
	pinnedOnline  = regexp.MustCompile(`(?i)status\s*=\s*'online'`)
)

// SQL の予約語。`FROM agents WHERE …` の `WHERE` を別名と読まないため。
var notAnAlias = map[string]bool{
	"where": true, "left": true, "right": true, "inner": true, "outer": true,
	"join": true, "order": true, "group": true, "limit": true, "on": true,
	"cross": true, "union": true, "having": true, "as": true, "and": true,
	"or": true, "offset": true, "for": true, "window": true,
}

// goneExclusionScopedToAgents — **駆動表の agents を** status で絞っているか。
//
// ★**別名に紐づけて見ること。** 同じ SQL にアラート側の
// `status IN ('open','investigating')` が入っていることが普通にあり、
// 素の `status` を探すとそれに当たる（手元の走査が実際に外した）。
func goneExclusionScopedToAgents(sql, alias string) bool {
	var hits []int
	if alias != "" {
		re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(alias) + `\.status\b`)
		for _, m := range re.FindAllStringIndex(sql, -1) {
			hits = append(hits, m[0])
		}
	} else {
		// 別名なし。修飾の付いていない `status` だけを見る。
		re := regexp.MustCompile(`(?i)(^|[^.\w])status\b`)
		for _, m := range re.FindAllStringIndex(sql, -1) {
			hits = append(hits, m[0])
		}
	}
	// ★**窓は一致の先頭から取る。** 後ろから取ると、窓の中に `status` の字が
	// 入らないので `status = 'online'` を探す判定が当たらない。
	// **この検査自身の自己検査（下）が捕まえた。**
	for _, end := range hits {
		to := end + 100
		if to > len(sql) {
			to = len(sql)
		}
		win := sql[end:to]
		if excludesAllGone(win) || pinnedOnline.MatchString(win) {
			return true
		}
	}
	return false
}

func attachesPerAgentAggregate(sql string) bool {
	return joinsPerAgent.MatchString(sql) || subPerAgent.MatchString(sql)
}

func TestNoPerAgentRowListIncludesGone(t *testing.T) {
	var bad, withheld []string
	sites := 0

	walkGoSources(t, func(path string, f *ast.File) {
		rel, _ := filepath.Rel(scanRoot, path)
		rel = filepath.ToSlash(rel)
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			text, descend := agentsAggregateText(n)
			if text == "" {
				return descend
			}
			m := drivingAgents.FindStringSubmatch(text)
			if m == nil {
				return descend
			}
			alias := m[1]
			if notAnAlias[strings.ToLower(alias)] {
				alias = ""
			}
			if !attachesPerAgentAggregate(text) {
				return descend
			}
			sites++
			if goneExclusionScopedToAgents(text, alias) {
				return descend
			}
			if reason, ok := perAgentRowLedger[rel]; ok && reason != "" {
				return descend
			}
			// ★**知らない部分がある SQL は「違反」と言わない。**
			// `joinConcat` は関数呼び出しや変数を `\x00` で残す。そこに
			// 絞り込みが入っていた可能性を否定できないので、**保留して数える**
			// （黙って緑にも赤にもしない）。
			if strings.Contains(text, "\x00") {
				withheld = append(withheld, fmt.Sprintf("%s: %s", rel, oneLineSQL(text)))
				return descend
			}
			bad = append(bad, fmt.Sprintf("%s: %s", rel, oneLineSQL(text)))
			return descend
		})
	})

	t.Logf("端末を 1 行ずつ並べる読み出し: %d 件 / 違反 %d 件 / 判定保留 %d 件",
		sites, len(bad), len(withheld))
	for _, w := range withheld {
		t.Logf("  保留（連結に未知の部分）: %s", w)
	}

	if sites < perAgentRowFloor {
		t.Errorf("走査で %d 件しか見つかりません（下限 %d）。"+
			"**判定が壊れると違反 0 件で緑になります。** 走査の方を直してください。",
			sites, perAgentRowFloor)
	}
	if len(bad) > 0 {
		t.Errorf("端末を 1 行ずつ並べる読み出し %d 件が退役端末を絞っていません。\n"+
			"**数えているものが何であれ、退役端末が 1 行として画面に出ます**"+
			"（実測 2026-11-22: 退役 6 台・稼働 4 台で、暗号化の網羅率が 40%% に見えた）。\n"+
			"駆動表に `AND <別名>.` + agentstatus.NotGoneSQL を足してください。\n  %s",
			len(bad), strings.Join(bad, "\n  "))
	}
}

func oneLineSQL(s string) string {
	s = strings.ReplaceAll(s, "\x00", "<未知>")
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > 150 {
		s = string([]rune(s)[:150]) + " …"
	}
	return s
}

// ★**判定そのものが効いていることを測る。** 走査ゲートは「出ないこと」を
// 証拠にできないので、**出るべき形を食わせて出ることを確かめる。**
func TestPerAgentRowJudgementCatchesTheAliasedForm(t *testing.T) {
	cases := []struct {
		name  string
		sql   string
		alias string
		want  bool
	}{
		{"別名つきで絞っている", "FROM agents a LEFT JOIN c ON c.agent_id = a.id WHERE a.status NOT IN ('deleted','inactive')", "a", true},
		{"別名つきで online に固定", "FROM agents a LEFT JOIN c ON c.agent_id = a.id WHERE a.status = 'online'", "a", true},
		{"★アラート側の status に当たらない", "FROM agents a LEFT JOIN (SELECT agent_id FROM alerts WHERE status IN ('open','investigating')) c ON c.agent_id = a.id", "a", false},
		{"★1 語だけでは足りない", "FROM agents a LEFT JOIN c ON c.agent_id = a.id WHERE a.status != 'deleted'", "a", false},
		{"別名なしで絞っている", "FROM agents WHERE status NOT IN ('deleted','inactive') ORDER BY created_at", "", true},
		{"別名なしで絞っていない", "FROM agents ORDER BY created_at DESC LIMIT $1", "", false},
	}
	for _, tc := range cases {
		if got := goneExclusionScopedToAgents(tc.sql, tc.alias); got != tc.want {
			t.Errorf("%s: 絞り込みの判定が %v（期待 %v）", tc.name, got, tc.want)
		}
	}
}
