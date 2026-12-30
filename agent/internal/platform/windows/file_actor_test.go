//go:build windows

package windows

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// **この検査は CI で走る**（`agent-os-tests.yml` の `Windows platform tests`）。
//
// ★ここには長らく「CI では走らない。ここが唯一の判定になる」と書いてあったが、
// **古くなっていた**。`ci.yml` の agent ジョブでは確かに動かないが、その後
// `agent-os-tests.yml` が windows-latest の PR ゲートとして入り、
// `//go:build windows` を持つ試験ファイルのあるパッケージを**ツリーから探して**
// `go test -v` にかけるようになった（そのジョブが作られた理由自体が、
// `internal/collector` の windows 試験がどこからも走らず、**落ちたまま出荷された**
// ことだった）。このファイルもその発見に引っかかる。
//
// 手元で回すなら Windows で `go test ./internal/platform/windows/ -run FileActor`。
// Linux からは `GOOS=windows go vet` と `go test -c` でコンパイルまでしか見られない。

func resetFileActor(t *testing.T, roots []string) {
	t.Helper()
	fileActorMu.Lock()
	fileActors = make(map[string]fileActorEntry, 256)
	fileActorRoots = nil
	fileActorMu.Unlock()
	if roots != nil {
		setFileActorRoots(roots)
	}
	fileActorMu.Lock()
	lastEvictLogAt, lastEvictLogTotal = time.Time{}, 0
	evictBucketAt, evictBucketCount, evictPeakPerSec = time.Time{}, 0, 0
	fileActorMu.Unlock()
	fileActorRecorded.Store(0)
	fileActorSkipped.Store(0)
	fileActorEvicted.Store(0)
	fileActorMatched.Store(0)
	fileActorMissed.Store(0)
	fileActorExpired.Store(0)
	fileActorDisabled.Store(false)
}

// 監視ルートの外は控えない。**ここが効き所** —— 以前はホスト上の全ファイル
// 作成が棚に入り、棚が溢れて監視対象の控えまで失われていた。
func TestFileActorIgnoresPathsOutsideTheWatchedRoots(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`, `C:\ProgramData`})

	inside := dosPathToNT(`C:\Users\alice\report.xlsx`)
	outside := dosPathToNT(`C:\Windows\System32\config\x.log`)

	recordFileActor(inside, 4321)
	recordFileActor(outside, 4322)

	if got := fileActorRecorded.Load(); got != 1 {
		t.Errorf("控えた件数が %d です（監視ルート内の 1 件だけのはず）", got)
	}
	if got := fileActorSkipped.Load(); got != 1 {
		t.Errorf("ルート外として捨てた件数が %d です（1 のはず）", got)
	}

	if _, pid := takeFileActor(`C:\Users\alice\report.xlsx`); pid != 4321 {
		t.Errorf("監視ルート内の実行主体を引き当てられません (pid=%d)", pid)
	}
	if _, pid := takeFileActor(`C:\Windows\System32\config\x.log`); pid != 0 {
		t.Errorf("ルート外の控えが残っています (pid=%d)", pid)
	}
}

// ルート未設定なら従来どおり全部控える（絞り込みが効かないより漏れない方を選ぶ）。
func TestFileActorRecordsEverythingWhenRootsAreUnset(t *testing.T) {
	resetFileActor(t, nil)

	recordFileActor(dosPathToNT(`C:\Windows\System32\x.log`), 777)
	if got := fileActorRecorded.Load(); got != 1 {
		t.Errorf("ルート未設定なのに控えていません (recorded=%d)", got)
	}
}

// ★**ファイル監視を切った構成では、何も控えないこと。**
//
// 監視ルートを設定するのはファイル収集器の Start で、`file_monitoring = false`
// ではそれが呼ばれない。ルート未設定は上の試験のとおり「全部控える」に倒れる
// （起動直後の競合に対する安全策）ので、**誰も引き当てない棚に、ホスト上の
// 全ファイル作成を控え続けていた。**
func TestFileActorRecordsNothingWhenFileMonitoringIsOff(t *testing.T) {
	resetFileActor(t, nil)
	t.Cleanup(func() { fileActorDisabled.Store(false) })

	// 前提: ルート未設定では控える（下の「控えない」が、別の理由で
	// 控えていないだけではないことを先に確かめる）。
	recordFileActor(dosPathToNT(`C:\Windows\System32\before.log`), 100)
	if got := fileActorRecorded.Load(); got != 1 {
		t.Fatalf("premise broken: ルート未設定で控えていません (recorded=%d)", got)
	}

	DisableFileActorRecording()
	recordFileActor(dosPathToNT(`C:\Windows\System32\after.log`), 101)
	if got := fileActorRecorded.Load(); got != 1 {
		t.Errorf("ファイル監視を切ったのに控えています (recorded=%d)。"+
			"**誰も読まない棚に、ホスト上の全ファイル作成が積まれます**", got)
	}

	// 削除・名前変更の棚（file_actor_ops.go）も同じ。
	opsBefore := fileOpRecorded.Load()
	recordFileOp(fileOpDelete, dosPathToNT(`C:\Windows\System32\gone.log`), 102, false)
	recordFileOp(fileOpRename, dosPathToNT(`C:\Windows\System32\moved.log`), 103, false)
	if got := fileOpRecorded.Load() - opsBefore; got != 0 {
		t.Errorf("ファイル監視を切ったのに削除・名前変更を %d 件控えています", got)
	}
}

// 満杯のときは最古を押し出して新しい方を入れる。
//
// **以前はここで記録せずに戻っていた。** 溢れるのは忙しい時間帯なので、
// その間に起きた作成が一件残らず主体不明になっていた（検証環境で
// 引き当て成功が深夜 2 時だけに集中していた形）。
func TestFileActorEvictsTheOldestInsteadOfDroppingTheNewest(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`})

	// 棚を埋める。時刻をずらして「最古」を作る。
	base := time.Now()
	fileActorMu.Lock()
	for i := 0; i < fileActorMax; i++ {
		key := strings.ToLower(dosPathToNT(fmt.Sprintf(`C:\Users\fill\%d`, i)))
		fileActors[key] = fileActorEntry{pid: uint32(i + 1), at: base.Add(time.Duration(i) * time.Millisecond)}
	}
	fileActorMu.Unlock()

	recordFileActor(dosPathToNT(`C:\Users\alice\newest.txt`), 9999)

	if got := fileActorEvicted.Load(); got != 1 {
		t.Errorf("押し出しが %d 件です（1 のはず）", got)
	}
	if _, pid := takeFileActor(`C:\Users\alice\newest.txt`); pid != 9999 {
		t.Errorf("満杯のときに新しい控えが入っていません (pid=%d)。"+
			"**これが元の不具合で、忙しい時間帯の主体が丸ごと失われる**", pid)
	}
	// 最古（i=0）が消えていること
	if _, pid := takeFileActor(`C:\Users\fill\0`); pid != 0 {
		t.Errorf("最古の控えが残っています (pid=%d)", pid)
	}
}

// 満杯の警告は**時間で間引く**。件数で間引いていたので、害の無い警告が
// ログの 48%（ENDPOINT-01 の 3,740 行中 1,791 行）を占めていた。
//
// 併せて、**1 行で押し出しレートが読める**ことも固定する。これが無いと
// 読む側は連続する 2 行の時刻差を取ることになり、1 行目（起動直後）には
// 対になる行が無い。
func TestFileActorEvictWarningIsThrottledByTimeNotCount(t *testing.T) {
	resetFileActor(t, nil)

	base := time.Now()

	// 1 件目は必ず出す（棚が初めて飽和した時刻が分かるように）。
	// 前回が無いので window=0 / inWindow=累計。
	fileActorMu.Lock()
	window, inWindow, peak, ok := shouldLogEvictAt(base, 1)
	fileActorMu.Unlock()
	if !ok {
		t.Fatal("最初の押し出しが出ていません。棚が飽和した時刻が記録から消えます")
	}
	if window != 0 || inWindow != 1 {
		t.Errorf("最初の 1 行が window=%v inWindow=%d です（0 と 1 のはず）", window, inWindow)
	}
	if peak != 0 {
		t.Errorf("バケツに何も入れていないのに peak=%d です", peak)
	}

	// 間隔の内側は、何件押し出しても出さない。**ここが件数で間引いていた分。**
	fileActorMu.Lock()
	_, _, _, ok = shouldLogEvictAt(base.Add(fileActorEvictLogEvery-time.Second), 5000)
	fileActorMu.Unlock()
	if ok {
		t.Errorf("間隔の内側で警告が出ています。4,999 件押し出しても 1 行も増えないこと"+
			"（件数で間引くと、害の無い警告がログを埋める。間隔=%v）", fileActorEvictLogEvery)
	}

	// 間隔を越えたら出す。経過と、その間の押し出し件数が載ること。
	at := base.Add(fileActorEvictLogEvery + time.Second)
	fileActorMu.Lock()
	window, inWindow, peak, ok = shouldLogEvictAt(at, 9001)
	fileActorMu.Unlock()
	if !ok {
		t.Fatalf("間隔（%v）を越えても警告が出ません", fileActorEvictLogEvery)
	}
	if want := at.Sub(base); window != want {
		t.Errorf("window が %v です（%v のはず）。これが無いと棚の深さを 1 行から出せません",
			window, want)
	}
	if inWindow != 9000 {
		t.Errorf("inWindow が %d です（9001-1=9000 のはず）。"+
			"押し出しレート R ≒ inWindow/window が読めなくなります", inWindow)
	}
	if peak != 0 {
		t.Errorf("バケツに何も入れていないのに peak=%d です", peak)
	}
}

// 期限切れは「控えが無い」と区別して数える。
// **0 件の理由が分からないまま放置しないため。**
func TestFileActorSeparatesExpiredFromMissing(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`})

	key := strings.ToLower(dosPathToNT(`C:\Users\bob\old.txt`))
	fileActorMu.Lock()
	fileActors[key] = fileActorEntry{pid: 42, at: time.Now().Add(-2 * fileActorTTL)}
	fileActorMu.Unlock()

	if _, pid := takeFileActor(`C:\Users\bob\old.txt`); pid != 0 {
		t.Errorf("期限切れの控えを返しています (pid=%d)", pid)
	}
	if fileActorExpired.Load() != 1 || fileActorMissed.Load() != 0 {
		t.Errorf("期限切れ=%d / 控え無し=%d（1 と 0 のはず）",
			fileActorExpired.Load(), fileActorMissed.Load())
	}

	takeFileActor(`C:\Users\bob\never-seen.txt`)
	if fileActorMissed.Load() != 1 {
		t.Errorf("控え無しを数えていません (missed=%d)", fileActorMissed.Load())
	}
}

// 引き当てたら PID を返す。名前が引けなくても PID は返す。
func TestFileActorReturnsThePIDEvenWhenTheNameCannotBeResolved(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`})

	// 実在しない PID。usernameForPID は失敗するはず。
	recordFileActor(dosPathToNT(`C:\Users\carol\a.txt`), 0xFFFFFFF0)

	name, pid := takeFileActor(`C:\Users\carol\a.txt`)
	if pid != 0xFFFFFFF0 {
		t.Errorf("PID を返していません (pid=%d)。名前が引けないことと、"+
			"主体が分からないことは別である", pid)
	}
	if name != "" {
		t.Logf("名前が引けた: %q（この PID が実在したということ。害は無い）", name)
	}
}

// ★★**窓の平均だけでは棚の深さを読み違える。最大レートも載せること。**
//
// 実測 (2026-10-15, ENDPOINT-01): 警告の窓は 4.43 時間で、その平均は 22 件/秒。
// しかし実際は**10 分以内に 350,286 件（≥ 584 件/秒）**で、以後ほぼ静かだった。
// 平均から Δ = max/R を読むと **27 倍安全側に外す**。
func TestEvictPeakPerSecIsReportedNotJustTheWindowAverage(t *testing.T) {
	resetFileActor(t, nil)
	base := time.Now()

	fileActorMu.Lock()
	defer fileActorMu.Unlock()

	// 1 行目を出して窓を開ける。
	if _, _, _, ok := shouldLogEvictAt(base, 1); !ok {
		t.Fatal("最初の押し出しが出ていません")
	}

	// 1 秒のあいだに 300 件（バースト）。
	for i := 0; i < 300; i++ {
		noteEvictRateAt(base.Add(time.Duration(i) * time.Millisecond))
	}
	// そのあと静かな時間を挟み、ぽつぽつ 1 秒に 1 件を 5 回。
	quiet := base.Add(2 * time.Second)
	for i := 0; i < 5; i++ {
		noteEvictRateAt(quiet.Add(time.Duration(i) * time.Second))
	}

	at := base.Add(fileActorEvictLogEvery + time.Second)
	window, inWindow, peak, ok := shouldLogEvictAt(at, 1+305)
	if !ok {
		t.Fatal("間隔を越えても警告が出ません")
	}

	// 窓の平均は小さい（ここが実測で 27 倍外した値）。
	avg := float64(inWindow) / window.Seconds()
	if avg > 10 {
		t.Fatalf("この検査の前提が崩れています（窓の平均 %.1f 件/秒）", avg)
	}
	// ★最大レートはバーストを捉えていること。
	if peak < 300 {
		t.Errorf("peak が %d です（バーストの 300 件/秒を捉えること）。"+
			"**平均 %.1f 件/秒だけでは棚の深さ Δ=max/R を読み違える**", peak, avg)
	}
}

// ★★**報告した秒を、次の窓の最大として出さないこと。**
//
// 以前は `evictPeakPerSec` だけを 0 に戻し、`evictBucketCount` を残していた。
// すると**いま報告した秒が次の窓の最大としてもう一度出る**ので、バーストの窓が
// peak=400 を出した直後、ほぼ静かな窓も 400 を出す —— `evicted_peak_per_sec` を
// 足した目的（Δ = max/R を読む）が裏返る。
//
// **バーストを「進行中のバケツ」のまま報告させる**のが要点。上の検査のように
// 静かな時間を挟んでバケツを確定させてしまうと、残る値が 1 になり、
// 持ち越しがあっても通ってしまう（実際にそれで見逃していた）。
//
// ★この検査は独立した関数にしてある。**fileActorMu を握ったまま
// resetFileActor を呼ぶとデッドロックする**（どちらも同じ錠を取る）。
// 上の検査の続きに書いたときにそれで CI が落ちた —— go vet もコンパイルも
// 捕まえられない種類で、実機の実行だけが見つけられる。
func TestEvictPeakDoesNotCarryIntoTheNextWindow(t *testing.T) {
	resetFileActor(t, nil)
	base := time.Now()

	fileActorMu.Lock()
	defer fileActorMu.Unlock()

	if _, _, _, ok := shouldLogEvictAt(base, 1); !ok {
		t.Fatal("最初の押し出しが出ていません")
	}
	// 同じ秒に 400 件。
	for i := 0; i < 400; i++ {
		noteEvictRateAt(base.Add(time.Duration(i) * time.Millisecond))
	}
	// その秒のうちに報告する ＝ バーストは「進行中のバケツ」として出る。
	_, _, peakBurst, ok := shouldLogEvictAt(base.Add(fileActorEvictLogEvery), 1+400)
	if !ok {
		t.Fatal("バーストの窓の警告が出ません")
	}
	if peakBurst < 400 {
		t.Fatalf("進行中のバケツが最大に数えられていません（peak=%d、400 を期待）", peakBurst)
	}

	// 次の窓はほぼ静か（1 件だけ）。前の窓の 400 を引きずらないこと。
	quietAt := base.Add(fileActorEvictLogEvery + time.Hour)
	noteEvictRateAt(quietAt)
	_, _, peakQuiet, ok := shouldLogEvictAt(quietAt.Add(fileActorEvictLogEvery), 1+401)
	if !ok {
		t.Fatal("静かな窓の警告が出ません")
	}
	if peakQuiet >= 400 {
		t.Errorf("静かな窓が peak=%d を出しています（1 を期待）。**報告した秒を捨てていないので、"+
			"バーストの最大が次の窓へ持ち越されている** —— Δ=max/R の読みが裏返る", peakQuiet)
	}
}
