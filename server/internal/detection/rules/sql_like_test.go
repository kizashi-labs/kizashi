package rules

import "testing"

// 再生が PostgreSQL の LIKE と同じに判定すること。
//
// strings.Contains に戻すと `\` と `_` の形が落ちる。いずれも本番の
// PostgreSQL と試験の再生が別の行を書き換える形で、マイグレーション 460 は
// `\` の形で 0 行に当たった。
func TestSQLLikeContainsMatchesPostgres(t *testing.T) {
	cases := []struct {
		inner, s string
		want     bool
	}{
		{`xfreerdp`, "a\nxfreerdp\nb", true},
		{`a.b`, "aXb", false}, // . は LIKE の記号ではない
		{`a.b`, "a.b", true},
		{`proc_name`, "procXname", true},          // _ は任意の 1 文字
		{`proc_name`, "procname", false},          // 1 文字ちょうど
		{`config\SYSTEM`, `config\SYSTEM`, false}, // \S は S そのもの（460 の形）
		{`config\SYSTEM`, "configSYSTEM", true},
		{`config\\SYSTEM`, `config\SYSTEM`, true}, // \\ で \ そのもの
		{`100\_pct`, "100Xpct", false},            // \_ は _ そのもの
		{`100\_pct`, "100_pct", true},
		{`a_b`, "a\nb", true},     // _ は改行にも当たる
		{`tail\`, `tail\`, false}, // 末尾の \ は PostgreSQL ではエラー
		{`日本_`, "日本語", true},      // _ は 1 バイトではなく 1 文字
	}
	for _, c := range cases {
		if got := sqlLikeContains(c.inner)(c.s); got != c.want {
			t.Errorf("LIKE '%%%s%%' に %q: got %v, want %v", c.inner, c.s, got, c.want)
		}
	}
}
