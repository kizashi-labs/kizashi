// attempts_survival_test.go — 試行記録を片付けてよいのは「据わった」ときだけ。
//
// **置かれたことと据わったことは違う。** エージェントの初回確認は起動 30 秒後で、
// ウォッチドッグの巻き戻し窓は 60 秒（cmd/watchdog の updateStableThreshold）。
// 走っているだけで数えを消すと、
//
//	入れ替え → 30 秒後に数えを消す → 45 秒後に落ちる → 巻き戻る → また入れる → …
//
// が無限に回り、上限 3 が永久に効かない。この形は実測されている
// （2026-09-01 の ETW 残存、2026-10-06 の 1.4.21→1.4.25）。
//
// レビュー (#1532) がこれを指摘した。最初の実装は「走っている実体のダイジェストと
// 一致したら消す」だけで、生存を見ていなかった。

package updater

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// **巻き戻し窓の中では片付けない。** ここが本題。
func TestAttemptsSurviveInsideTheRollbackWindow(t *testing.T) {
	dataDir := t.TempDir()
	self := fakeSelf(t, "据わったかどうか分からない実体")
	u := New("http://127.0.0.1:1", "agent-1", "1.4.26", dataDir)
	// 初回確認は起動 30 秒後。巻き戻し窓（60 秒）の内側である。
	u.startedAt = time.Now().Add(-30 * time.Second)

	writeAttempts(t, dataDir, self, maxApplyAttempts-1)
	u.clearAttemptsIfApplied()

	a := readAttempts(t, dataDir)
	if a.Version != self || a.Attempts != maxApplyAttempts-1 {
		t.Fatalf("巻き戻し窓の内側で数えを消しています: %+v。"+
			"落ちて巻き戻る実体に上限が効かなくなります", a)
	}
	// もう一度適用に入れば上限に達する —— 回り続ける端末が打ち切られること。
	u.recordAttempt(self)
	if !u.attemptsExhausted(self) {
		t.Error("上限に達しません。swap → crash → rollback が無限に回ります")
	}
}

// 窓を抜ければ片付く。歯止めは壊れた環境を打ち切るためのもので、
// 据わった更新を打ち切るためのものではない。
func TestAttemptsAreClearedOnceItSurvived(t *testing.T) {
	dataDir := t.TempDir()
	self := fakeSelf(t, "据わった実体")
	u := New("http://127.0.0.1:1", "agent-1", "1.4.26", dataDir)
	u.startedAt = time.Now().Add(-clearAttemptsAfterUptime)

	writeAttempts(t, dataDir, self, 2)
	u.clearAttemptsIfApplied()

	if _, err := os.Stat(filepath.Join(dataDir, ".update-attempts")); !os.IsNotExist(err) {
		t.Fatalf("据わっても片付いていません: %+v", readAttempts(t, dataDir))
	}
}

// **ウォッチドッグの巻き戻し窓より長いこと。** 短いと、巻き戻される実体が
// 数えを消してから落ちる。
//
// ウォッチドッグは package main なので取り込めない。原文を読んで突き合わせる
// （この repo の既存の作法: rulepack_is_the_source_test.go など）。
// あちらの 60 秒が動いたら、ここが落ちて気づける。
func TestOurWaitExceedsTheWatchdogRollbackWindow(t *testing.T) {
	const rel = "../../cmd/watchdog/main.go"
	src, err := os.ReadFile(rel)
	if err != nil {
		t.Fatalf("ウォッチドッグの原文を読めません（移動したならこの検査も直す）: %v", err)
	}

	window, ok := constDuration(t, rel, src, "updateStableThreshold")
	if !ok {
		t.Fatal("updateStableThreshold が見つかりません。" +
			"名前が変わったなら、片付けの待ち時間との関係を読み直すこと")
	}
	if clearAttemptsAfterUptime <= window {
		t.Errorf("片付けの待ち %v が巻き戻し窓 %v を超えていません。"+
			"巻き戻される実体が、落ちる前に数えを消します",
			clearAttemptsAfterUptime, window)
	}

	// 初回確認（起動 30 秒後、cmd/agent/main.go）より長いこと。同じ中身を
	// 配られ続ける形は、そこで毎回適用に入るので、ここまで生き延びない。
	if clearAttemptsAfterUptime <= 30*time.Second {
		t.Errorf("片付けの待ち %v が初回確認の 30 秒以下です", clearAttemptsAfterUptime)
	}
}

// constDuration は `<name> = <n> * time.<Unit>` の形の定数を読む。
func constDuration(t *testing.T, path string, src []byte, name string) (time.Duration, bool) {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	if err != nil {
		t.Fatalf("解析できません: %v", err)
	}
	var out time.Duration
	var found bool
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != name || len(vs.Values) != 1 {
			return true
		}
		bin, ok := vs.Values[0].(*ast.BinaryExpr)
		if !ok {
			return true
		}
		lit, ok := bin.X.(*ast.BasicLit)
		if !ok {
			return true
		}
		sel, ok := bin.Y.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		unit := map[string]time.Duration{
			"Second": time.Second, "Minute": time.Minute, "Hour": time.Hour,
		}[sel.Sel.Name]
		if unit == 0 {
			return true
		}
		var n64 int64
		for _, c := range lit.Value {
			if c < '0' || c > '9' {
				return true
			}
			n64 = n64*10 + int64(c-'0')
		}
		out, found = time.Duration(n64)*unit, true
		return false
	})
	if !found && !strings.Contains(string(src), name) {
		return 0, false
	}
	return out, found
}

// **起動時刻が入っていない Updater は「据わっていない」。**
//
// startedAt は New でしか入らない。ゼロ値を素朴に引き算すると time.Since が
// 2000 年あまりを返すので、素のリテラルで組んだ Updater では生存の判定が常に
// 通り、歯止めが黙って外れる（fail-open）。レビュー (2026-11-01) の指摘。
func TestAZeroStartTimeIsNotSettled(t *testing.T) {
	dataDir := t.TempDir()
	self := fakeSelf(t, "リテラルで組まれた実体")

	// New を通さない。startedAt はゼロ値。
	u := &Updater{dataDir: dataDir}

	if u.settledFor(clearAttemptsAfterUptime) {
		t.Error("起動時刻が無いのに「据わった」と答えています（歯止めが fail-open）")
	}

	writeAttempts(t, dataDir, self, maxApplyAttempts-1)
	u.clearAttemptsIfApplied()

	if a := readAttempts(t, dataDir); a.Version != self || a.Attempts != maxApplyAttempts-1 {
		t.Fatalf("ゼロ値の起動時刻で数えを消しています: %+v", a)
	}
}

// New を通れば据わる（ゼロ値の扱いが、正しい経路まで止めていないこと）。
func TestNewSetsTheStartTime(t *testing.T) {
	u := New("http://127.0.0.1:1", "agent-1", "1.4.26", t.TempDir())
	if u.startedAt.IsZero() {
		t.Fatal("New が起動時刻を入れていません")
	}
	if u.settledFor(0) != true {
		t.Error("New 直後に 0 秒の生存すら認めていません")
	}
	if u.settledFor(clearAttemptsAfterUptime) {
		t.Error("起動直後に据わったと答えています")
	}
}
