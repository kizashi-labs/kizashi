package detection

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// この 1 本が守るのは、**この repo で 4 度目の CHECK 追記漏れ**である。
//
// `stampCurateState` が書く値は rules.curate_state にそのまま入る。その値が
// rules_curate_state_check に載っていないと UPDATE は 23514 で拒否されるが、
// 呼び出し側は **要求そのものを失敗させない**（見送り理由が消えるだけで、
// 次の周回が同じ判定をやり直すため）。つまり curate ラウンドは成功したように
// 見え、状態ビューだけが「まだ見ていない」と「見たうえで見送った」を
// 区別できなくなる。
//
// 実測 (2026-09-14, 検証EC2): `builtin_duplicate` が 278 の CHECK に無いまま
// コードだけ増えていて、
//
//	edr_scheduler_runs_total{scheduler="curate_scheduler"}      7
//	edr_scheduler_failures_total{scheduler="curate_scheduler"}  7
//	edr_scheduler_last_success_timestamp_seconds{...}            無し
//
// ——`tick.FailComponent` がこの回を落とすので last_success が**原理的に
// 二度と進まない**。`EDRSchedulerNeverSucceeded` はこれを鳴らしていた。
// 先行例は events.event_type の 3 回（`internal/ingestion/event_type_constraint_test.go`）。
//
// 新しい curate_state を足すときは、**migration も同じ PR に入れること。**

// curateStateConstraintMarkers は rules_curate_state_check を作る/書き換える
// migration を拾う条件。名前付き制約しか無いので綴りは 1 つ。
var curateStateConstraintMarkers = []string{"rules_curate_state_check"}

var (
	sqlLineCommentRe = regexp.MustCompile(`--[^\n]*`)
	sqlIdentLiteral  = regexp.MustCompile(`'([a-z0-9_]+)'`)
	goIdentLiteral   = regexp.MustCompile(`"([a-z0-9_]+)"`)
	// stampCurateState(ctx, "<state>", ...) の第 2 引数。呼び出しは
	// curate_service.go に固まっているが、綴りではなく**呼び出しの形**で
	// 拾うので、別ファイルに増えても追随する。
	stampCallRe = regexp.MustCompile(`stampCurateState\(\s*[^,]+,\s*("[a-z0-9_]+"|[A-Za-z0-9_.]+)\s*,`)
	// rules の UPDATE に curate_state='<state>' を直書きする経路。
	inlineStateRe = regexp.MustCompile(`curate_state\s*=\s*'([a-z0-9_]+)'`)
)

// permittedCurateStatesFromMigrations は migrations 一式から
// 「rules.curate_state に許可されうる値」の上界を復元する。
//
// 制約に触れる migration に現れる引用符付きリテラルを全部集めるという
// 粗い上界を取る（SQL パーサを書かないため）。過大評価は偽陰性の方向に
// しか効かず、実際の欠陥（値がどの migration にも一度も現れない）は
// この粗さでも確実に捕まる。
func permittedCurateStatesFromMigrations(t *testing.T) (map[string]bool, int) {
	t.Helper()

	dir := filepath.Join("..", "..", "migrations")
	paths, err := filepath.Glob(filepath.Join(dir, "*.sql"))
	if err != nil {
		t.Fatalf("migrations の走査に失敗しました: %v", err)
	}
	if len(paths) == 0 {
		t.Fatalf("migrations が 1 本も見つかりません (%s)。テストの参照パスが壊れています", dir)
	}
	sort.Strings(paths)

	permitted := make(map[string]bool)
	matched := 0
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s を読めませんでした: %v", p, err)
		}
		sql := string(b)
		hit := false
		for _, m := range curateStateConstraintMarkers {
			if strings.Contains(sql, m) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		matched++
		for _, m := range sqlIdentLiteral.FindAllStringSubmatch(sqlLineCommentRe.ReplaceAllString(sql, ""), -1) {
			permitted[m[1]] = true
		}
	}
	return permitted, matched
}

// writtenCurateStates は Go 側が rules.curate_state に書きうる値を集める。
//
// **package の中だけを見ない。** `internal/store/rules.go` にも
// curate_state を動かす UPDATE があり、書き手が増える先はここに限らない。
func writtenCurateStates(t *testing.T) map[string]string {
	t.Helper()

	var paths []string
	root := filepath.Join("..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ソースの走査に失敗しました: %v", err)
	}
	if len(paths) == 0 {
		t.Fatalf("Go ソースが 1 本も見つかりません (%s)。走査の参照パスが壊れています", root)
	}
	sort.Strings(paths)

	written := make(map[string]string)
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s を読めませんでした: %v", p, err)
		}
		src := string(b)
		for _, m := range stampCallRe.FindAllStringSubmatch(src, -1) {
			// 定数や変数で渡している呼び出しは、この粗い走査では値が
			// 分からない。**黙って見逃さず、落とす。**
			if !strings.HasPrefix(m[1], `"`) {
				t.Errorf("%s: stampCurateState の状態名が文字列リテラルではありません (%s)。"+
					"このテストは値を追えないので、リテラルで渡すか走査を拡張してください", p, m[1])
				continue
			}
			written[goIdentLiteral.FindStringSubmatch(m[1])[1]] = p
		}
		for _, m := range inlineStateRe.FindAllStringSubmatch(src, -1) {
			written[m[1]] = p
		}
	}
	return written
}

func TestCurateStateValuesArePermittedByMigrations(t *testing.T) {
	permitted, matched := permittedCurateStatesFromMigrations(t)
	if matched == 0 {
		t.Fatalf("rules_curate_state_check に触れる migration が 1 本も見つかりません。"+
			"制約の名前が変わったなら curateStateConstraintMarkers を直してください (%v)",
			curateStateConstraintMarkers)
	}

	written := writtenCurateStates(t)
	if len(written) == 0 {
		t.Fatal("curate_state を書く経路が 1 つも見つかりません。走査が壊れています")
	}

	var missing []string
	for state, file := range written {
		if !permitted[state] {
			missing = append(missing, state+" ("+file+")")
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("rules.curate_state に書かれうるが CHECK 制約に無い値が %d 件あります:\n  %s\n"+
			"この UPDATE は 23514 で拒否されますが、呼び出し側は要求を失敗させないので "+
			"**見送り理由だけが静かに消え**、curate_scheduler の last_success が二度と進みません。"+
			"migration を同じ PR に入れてください",
			len(missing), strings.Join(missing, "\n  "))
	}
}
