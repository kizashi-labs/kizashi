package srcscan

import (
	"regexp"
	"strings"
	"testing"
)

// SQLStrings が SQL の文を**最後まで**取り出すこと。
//
// ★走査ゲートは「出ないこと」を証拠にできない。ここでは**出るべき形を食わせて
// 出ることを確かめる。**
func TestSQLStringsReadsTheWholeStatement(t *testing.T) {
	fromAlerts := regexp.MustCompile(`(?i)FROM\s+alerts\b`)
	consts := map[string]string{"demo.ActiveSQL": "'open','investigating'"}

	cases := []struct {
		name       string
		src        string
		wantFound  bool   // `FROM alerts` の文として拾えること
		wantHas    string // Text に含まれるべき綴り（空なら見ない）
		wantUnknwn bool   // Unknown の印が残るべきか
	}{
		{
			name:      "生文字列",
			src:       "package p\nvar q = `SELECT COUNT(*) FROM alerts WHERE status='open'`\n",
			wantFound: true, wantHas: "status='open'", wantUnknwn: false,
		},
		{
			// ★**Codex のレビュー指摘（#2062 P2）。** 引用符を外すだけだと
			// `\n` が「バックスラッシュ + n」のまま残り、`FROM\s+alerts` に
			// 当たらない。**その文は走査から黙って消える** —— 違反とも保留とも
			// 数えられないので、ゲートは「違反 0 件」で緑になる。
			name:      "二重引用符（改行の表記が入っている）",
			src:       "package p\nvar q = \"SELECT COUNT(*) FROM\\nalerts WHERE status='open'\"\n",
			wantFound: true, wantHas: "status='open'", wantUnknwn: false,
		},
		{
			name:      "二重引用符（タブの表記）",
			src:       "package p\nvar q = \"SELECT\\tCOUNT(*)\\tFROM alerts WHERE status='open'\"\n",
			wantFound: true, wantHas: "status='open'", wantUnknwn: false,
		},
		{
			// ★連結の途中の関数呼び出しで切れないこと。正規表現版が実際に
			// 外した所（`+uebaNetworkCountSQL(plan)+` の先が見えなかった）。
			name:      "連結の途中に関数呼び出し",
			src:       "package p\nfunc g(int) string { return \"\" }\nvar q = `SELECT COUNT(*) FROM alerts WHERE ` + g(1) + ` AND status='open'`\n",
			wantFound: true, wantHas: "status='open'", wantUnknwn: true,
		},
		{
			name:      "知っている定数は値に展開する",
			src:       "package p\nvar q = `SELECT COUNT(*) FROM alerts WHERE status IN (` + demo.ActiveSQL + `)`\n",
			wantFound: true, wantHas: "'open','investigating'", wantUnknwn: false,
		},
		{
			name:      "知らない定数は印を残し、名前は覚える",
			src:       "package p\nvar q = `SELECT COUNT(*) FROM alerts WHERE ` + other.Mystery + `\n`\n",
			wantFound: true, wantHas: "", wantUnknwn: true,
		},
	}

	for _, tc := range cases {
		texts, err := SQLStrings("x.go", []byte(tc.src), consts)
		if err != nil {
			t.Errorf("%s: parse できません: %v", tc.name, err)
			continue
		}
		var hit *SQLText
		for i := range texts {
			if fromAlerts.MatchString(texts[i].Text) {
				hit = &texts[i]
				break
			}
		}
		if (hit != nil) != tc.wantFound {
			t.Errorf("%s: `FROM alerts` の文を拾えたか = %v（期待 %v）。"+
				"**拾えないと、その文は走査から黙って消えます**（違反とも保留とも"+
				"数えられない）。取れた文: %v",
				tc.name, hit != nil, tc.wantFound, flatten(texts))
			continue
		}
		if hit == nil {
			continue
		}
		if tc.wantHas != "" && !hit.Contains(tc.wantHas) {
			t.Errorf("%s: 文の後半 %q が見えていません。取れた文: %q",
				tc.name, tc.wantHas, oneLineText(hit.Text))
		}
		if hit.HasUnknown != tc.wantUnknwn {
			t.Errorf("%s: Unknown の印 = %v（期待 %v）。"+
				"**空文字で埋めると「絞り込みが無い SQL」に見えます**。取れた文: %q",
				tc.name, hit.HasUnknown, tc.wantUnknwn, oneLineText(hit.Text))
		}
	}
}

// 知らない定数の**名前**が残ること。
//
// ★値を知らなくても「その定数を使っている」ことは言える。Unknown で潰すと、
// 語彙を 1 か所から取っているかを見たい検査が答えを失う。
func TestSQLStringsRemembersIdentifierNames(t *testing.T) {
	src := "package p\nvar q = `SELECT 1 FROM alerts WHERE ` + agentstatus.AlertNotOfGoneAgentSQL\n"
	texts, err := SQLStrings("x.go", []byte(src), nil)
	if err != nil {
		t.Fatalf("parse できません: %v", err)
	}
	var found bool
	for _, q := range texts {
		if q.UsesIdent("agentstatus.AlertNotOfGoneAgentSQL") {
			found = true
		}
	}
	if !found {
		t.Error("識別子の名前を覚えていません。" +
			"**値を展開しない定数（本文に別の表が出るもの）は名前でしか見られません**")
	}
}

func flatten(texts []SQLText) []string {
	out := make([]string, 0, len(texts))
	for _, q := range texts {
		out = append(out, oneLineText(q.Text))
	}
	return out
}

func oneLineText(s string) string {
	s = strings.ReplaceAll(s, Unknown, "<未知>")
	return strings.Join(strings.Fields(s), " ")
}
