package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 更新を用意して終了した状態を見分けられること。
//
// **エージェントは更新のとき自分から終了します。**
//
//	[updater] アップデートを適用しました。ウォッチドッグによる再起動を待機します
//	→ os.Exit(0)
//
// watchdog 側のコメントは「エージェントは自分では止まらないので、頼んでいない
// 終了は攻撃かクラッシュ」と書いていました。**この一点だけが例外**で、除外が
// 抜けていたため更新のたびに必ず 1 件、改ざん所見が上がっていました。
//
// 検証端末での実測 (2026-09-01):
//
//	[tamper] 改ざんの疑いを検知しサーバへ報告しました type=agent_exited
//	reason="エージェントプロセスが予期せず終了しました"
//
// **更新は正常運用で毎回起きるので、毎回鳴る所見は本物の強制終了を隠します。**
func TestStagedUpdateIsDistinguishableFromTampering(t *testing.T) {
	d := t.TempDir()

	if updatePending(d) {
		t.Fatal("マーカーが無いのに「更新を用意した」と判定しています")
	}

	if err := os.WriteFile(filepath.Join(d, ".update-pending"),
		[]byte(`{"version":"1.4.0"}`), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if !updatePending(d) {
		t.Error("更新マーカーがあるのに見つけられません。" +
			"**更新のたびに改ざん所見が上がり、本物の強制終了が埋もれます**")
	}
}

// マーカーはバイナリの場所ではなく、エージェントの dataDir で探すこと。
//
// updater が書くのは設定ファイルのディレクトリです（#919）。ここを間違えると
// 「毎回鳴る」に戻ります。
func TestMarkerIsLookedUpInTheAgentDataDir(t *testing.T) {
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	// updater は設定側に書きます。
	if err := os.WriteFile(filepath.Join(root, ".update-pending"), []byte("{}"), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	if updatePending(binDir) {
		t.Error("バイナリのディレクトリで見つかってしまいました（設定側にあるはずです）")
	}
	if !updatePending(root) {
		t.Error("設定側のマーカーを見つけられません")
	}
}

// recordAgentDeath が「更新を用意した終了」で呼ばれないよう配線されていること。
//
// **updatePending が正しくても、呼び出し側で使っていなければ同じです。**
// 実際、除外を外す変異を当てたときに落ちるテストが 1 つもありませんでした ——
// 判定関数だけを見ていて、それが効いている場所を見ていなかったためです。
func TestDeathReportIsGuardedByStagedUpdate(t *testing.T) {
	src := mustReadSource(t, "main.go")

	call := strings.Index(src, "recordAgentDeath(configFile")
	if call < 0 {
		t.Fatal("recordAgentDeath の呼び出しが見つかりません。走査が届いていません")
	}
	// 呼び出しを含む if 文の条件を取り出します。
	guardStart := strings.LastIndex(src[:call], "if ")
	if guardStart < 0 {
		t.Fatal("呼び出しを守る if が見つかりません")
	}
	guard := src[guardStart:call]
	if !strings.Contains(guard, "!stagedUpdate") {
		t.Errorf("recordAgentDeath が更新終了で除外されていません。条件: %q\n"+
			"  **更新は正常運用で毎回起きるので、毎回鳴る所見は本物の強制終了を隠します**",
			strings.TrimSpace(guard))
	}
}

// 入れ替えの直後に「更新を用意して」正常終了した新しい版を、壊れているとみなして
// 巻き戻さないこと。
//
// 2026-10-06、1.4.21 → 1.4.25 で検証端末 2 台とも実測:
//
//	08:59:33 バイナリのスワップが完了しました version=1.4.25
//	09:00:03 エージェントプロセスが予期せず終了しました exit_code=0 run_duration=31s
//	09:00:03 アップデート後にクラッシュを検出しました — バックアップから復元します
//	09:00:03 エージェントは更新を用意して終了しました。改ざんとしては記録しません
//
// 新しい agent はウォッチドッグの更新を用意して exit 0 しただけでした。改ざん
// 判定はそれを見分けていたのに、巻き戻しの判定だけが見ておらず、1.4.25 を
// 捨てて 1.4.21 へ戻していました。
func TestShouldRollback(t *testing.T) {
	quick := updateStableThreshold / 2
	crash := errors.New("exit status 2")
	cases := []struct {
		name      string
		updateRun bool
		ran       time.Duration
		staged    bool
		exitCode  int
		err       error
		want      bool
	}{
		{"入れ替え直後に落ちた", true, quick, false, 2, crash, true},
		{"入れ替え直後に、印なしで exit 0", true, quick, false, 0, nil, true},
		{"入れ替え直後に、更新を用意して exit 0（2026-10-06 の件）", true, quick, true, 0, nil, false},
		{"更新の印はあるが異常終了", true, quick, true, 2, crash, true},
		{"更新の印はあるが exit 1", true, quick, true, 1, nil, true},
		{"入れ替え後、十分に動いてから落ちた", true, updateStableThreshold, false, 2, crash, false},
		{"入れ替えていない回", false, quick, false, 2, crash, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := shouldRollback(c.updateRun, c.ran, c.staged, c.exitCode, c.err); got != c.want {
				t.Errorf("shouldRollback = %v, want %v", got, c.want)
			}
		})
	}
}

// 監督ループの巻き戻しが shouldRollback を通り、その時点で更新の印を読んで
// いること。判定関数だけが正しくても、呼び出し側が印を渡していなければ同じです。
func TestRollbackIsGuardedByStagedUpdate(t *testing.T) {
	src := mustReadSource(t, "main.go")
	loop := src[strings.Index(src, "func runSupervisor("):]

	call := strings.Index(loop, "rolledBack := shouldRollback(")
	if call < 0 {
		t.Fatal("巻き戻しの判定が shouldRollback を通っていません。" +
			"**更新を用意して終了した新しい版を、クラッシュとして巻き戻します**")
	}
	staged := strings.Index(loop, "stagedUpdate := updatePending(dataDir)")
	if staged < 0 || staged > call {
		t.Error("更新の印を、巻き戻しの判定より前に読んでいません")
	}
	if !strings.Contains(loop[call:call+120], "stagedUpdate") {
		t.Errorf("shouldRollback に更新の印が渡っていません: %q", loop[call:call+120])
	}
}
