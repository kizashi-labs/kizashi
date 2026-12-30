package tick

import (
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**譲った窓が記録されること。**
//
// `Exclusive` は窓を取れなかったインスタンスで何もしない（それは正しい）。
// だが記録も何も動かないので、毎周期譲る側に固定されたインスタンスでは
// `edr_scheduler_last_run_timestamp_seconds` が「最後に勝った時刻」で凍る。
// 8 日経つと EDRSchedulerSilentTooLong が鳴り、**クラスタがどれだけ健全でも
// 消えない**（止まったワーカーと外から区別できない）。
//
// 値そのものは読まない。`prometheus/testutil` を使うと `client_model` が
// 直接の依存に格上げされるので、**この package の他の検査と同じやり方**で
// 実装が本当に呼んでいることを読む（`tracked_workers_test.go` の注記）。
//
// funcBody は波括弧を数えて関数本体を切り出す。`${...}` のような入れ子で
// 途中で止まらないようにするため（正規表現の `\{(.*?)\}` は実際にそれで
// 壊れた —— #1251 の `check_captured_stdout.py`）。
func funcBody(src, name string) string {
	i := strings.Index(src, "func "+name+"(")
	if i < 0 {
		return ""
	}
	open := strings.Index(src[i:], "{")
	if open < 0 {
		return ""
	}
	depth, start := 0, i+open
	for j := start; j < len(src); j++ {
		switch src[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[start : j+1]
			}
		}
	}
	return ""
}

func tickSource(t *testing.T, file string) string {
	t.Helper()
	// 注記を落として返す（srcscan）。注記に同じ文字列があっても満たされないように（台帳 P4-22）。
	code, err := srcscan.ReadCode(file)
	if err != nil {
		t.Fatalf("%s を読めません: %v", file, err)
	}
	return code
}

// 譲ったときに動く記録と、動いてはいけない記録。
func TestYieldedWindowMovesLastTickButNotRuns(t *testing.T) {
	body := funcBody(tickSource(t, "exclusive.go"), "noteSkipped")
	if body == "" {
		t.Fatal("noteSkipped の定義が見つかりません。" +
			"名前が変わったならこの検査の目印も直すこと")
	}

	for _, want := range []string{
		"metrics.SchedulerYields",
		"metrics.SchedulerLastTickTimestamp",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("noteSkipped が %s を押していません。"+
				"譲る側に固定されたインスタンスで、沈黙の警報が永久に鳴ります", want)
		}
	}

	// **走っていないものを走ったと数えないこと。** ここを混ぜると
	// 「登録したのに回っていない」を見る仕組み（registered と runs_total の
	// 組み合わせ）が潰れる。
	for _, forbidden := range []string{
		"metrics.SchedulerRuns",
		"metrics.SchedulerLastRunTimestamp",
		"metrics.SchedulerLastSuccessTimestamp",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("noteSkipped が %s を押しています。"+
				"譲った側が走ったことになり、健全なワーカーと同じ姿になります", forbidden)
		}
	}
}

// 走った側でも last_tick が動くこと。**排他を使わないワーカーでは
// last_run と同じ値になる**ので、そちらの警報の意味は変わらない。
func TestRunAlsoMovesLastTick(t *testing.T) {
	body := funcBody(tickSource(t, "tick.go"), "Run")
	if body == "" {
		t.Fatal("Run の定義が見つかりません")
	}
	if !strings.Contains(body, "metrics.SchedulerLastTickTimestamp") {
		t.Fatal("Run が last_tick を押していません。" +
			"排他を使わないワーカーが全部沈黙扱いになります")
	}
	if !strings.Contains(body, "metrics.SchedulerLastRunTimestamp") {
		t.Error("premise broken: Run が last_run を押していません。" +
			"2 つの指標の意味が入れ替わっていないか確かめること")
	}
}

// 表が無くて排他できなかった回も、走ったのだから記録される（Run を通る）こと。
//
// ここが `Run` を通らない形に変わると、migration を流していない配備で
// **仕事は走っているのに沈黙の警報が鳴る**という、いちばん紛らわしい姿になる。
func TestFailOpenStillGoesThroughRun(t *testing.T) {
	body := funcBody(tickSource(t, "exclusive.go"), "Exclusive")
	if body == "" {
		t.Fatal("Exclusive の定義が見つかりません")
	}
	i := strings.Index(body, "missingLeaseTable(err)")
	if i < 0 {
		t.Fatal("表が無い場合の分岐が見つかりません")
	}
	// 分岐の中で Run を呼んでいること。後ろ 200 文字に限って見る ——
	// 関数の末尾の Run を拾ってしまうと、この検査は何も言わなくなる。
	window := body[i:min(len(body), i+200)]
	if !strings.Contains(window, "Run(ctx, name, fn)") {
		t.Error("表が無いときに Run を通っていません。" +
			"走っているのに記録が残らず、沈黙の警報が鳴ります")
	}
}
