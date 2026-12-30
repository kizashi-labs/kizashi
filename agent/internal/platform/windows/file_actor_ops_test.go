//go:build windows

package windows

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// 検査の下ごしらえ: 両方の棚を空に、監視ルート無し、短い待ち時間。元に戻す。
func setupFileOps(t *testing.T) {
	t.Helper()
	fileActorMu.Lock()
	savedActors, savedRoots := fileActors, fileActorRoots
	fileActors = map[string]fileActorEntry{}
	fileActorRoots = nil
	fileActorMu.Unlock()

	fileOpMu.Lock()
	savedOps := fileOps
	fileOps = map[fileOpKey]fileActorEntry{}
	// ★**見張りと鍵別の内訳も戻す。** 同じ錠が守っているものを 1 つでも
	// 残すと、前の検査の数が次の検査の答えになる（この束は全部 1 か所で
	// 初期化する）。
	savedWatch, savedMissKeys, savedOther := fileOpWatch, fileOpMissByKey, fileOpMissKeysOther
	savedExpKeys, savedExpOther := fileOpExpiredByKey, fileOpExpiredKeysOther
	fileOpWatch = map[fileOpKey]opWatch{}
	fileOpMissByKey = map[string]uint64{}
	fileOpMissKeysOther = 0
	fileOpExpiredByKey = map[string]uint64{}
	fileOpExpiredKeysOther = 0
	fileOpMu.Unlock()

	// 遅れの刻みも戻す（錠の外の atomic だが、残すと前の検査の数が次の答えになる）。
	savedLag := [4]uint64{
		fileOpExpiredLag5to10.Load(), fileOpExpiredLag10to30.Load(),
		fileOpExpiredLag30plus.Load(), fileOpExpiredLagMaxMs.Load(),
	}
	fileOpExpiredLag5to10.Store(0)
	fileOpExpiredLag10to30.Store(0)
	fileOpExpiredLag30plus.Store(0)
	fileOpExpiredLagMaxMs.Store(0)
	t.Cleanup(func() {
		fileOpExpiredLag5to10.Store(savedLag[0])
		fileOpExpiredLag10to30.Store(savedLag[1])
		fileOpExpiredLag30plus.Store(savedLag[2])
		fileOpExpiredLagMaxMs.Store(savedLag[3])
	})

	savedW, savedOW, savedP := fileActorRetryWindow, fileOpRetryWindow, fileActorRetryPoll
	fileActorRetryWindow, fileOpRetryWindow, fileActorRetryPoll = time.Second, 150*time.Millisecond, 5*time.Millisecond

	t.Cleanup(func() {
		fileActorMu.Lock()
		fileActors, fileActorRoots = savedActors, savedRoots
		fileActorMu.Unlock()
		fileOpMu.Lock()
		fileOps = savedOps
		fileOpWatch, fileOpMissByKey, fileOpMissKeysOther = savedWatch, savedMissKeys, savedOther
		fileOpExpiredByKey, fileOpExpiredKeysOther = savedExpKeys, savedExpOther
		fileOpMu.Unlock()
		fileActorRetryWindow, fileOpRetryWindow, fileActorRetryPoll = savedW, savedOW, savedP
	})
}

// sampledOpMiss は shouldSampleOpMissAt が標本を出すと言ったか。
func sampledOpMiss(now time.Time, total uint64) bool {
	gate, _ := shouldSampleOpMissAt(now, total)
	return gate != opMissGateNone
}

// resetOpMissSampler は標本の門を未使用の状態に戻し、検査の後で元に戻す。
func resetOpMissSampler(t *testing.T) {
	t.Helper()
	opMissSampleMu.Lock()
	savedAt, savedTotal := lastOpMissSampleAt, lastOpMissSampleTotal
	lastOpMissSampleAt, lastOpMissSampleTotal = time.Time{}, 0
	opMissSampleMu.Unlock()
	t.Cleanup(func() {
		opMissSampleMu.Lock()
		lastOpMissSampleAt, lastOpMissSampleTotal = savedAt, savedTotal
		opMissSampleMu.Unlock()
	})
}

func ntFor(t *testing.T, dos string) string {
	t.Helper()
	nt := dosPathToNT(dos)
	if nt == dos {
		t.Skip("このホストでは C: の NT パスを引けません")
	}
	return nt
}

// ★★**ETW の DeletePath / RenamePath が、それぞれの棚に入ること。**
//
// 受け口から棚までを通しで見る。イベント番号（26 / 27）とプロパティ名
// （FilePath —— 作成の FileName ではない）を取り違えると、ここが空になる。
func TestETWDeleteAndRenameAreRecordedFromTheRealHandler(t *testing.T) {
	setupFileOps(t)
	const del, ren = `C:\Users\test\gone.txt`, `C:\Users\test\renamed.txt`
	c := &ETWPipeCollector{}

	// ★**番号は実測値をそのまま書く。** 定数を使うと、定数を取り違えたとき
	// 検査も同じ番号を送って通ってしまう（変異で実際にそうなった）。
	// 26 / 27 は検証端末の Kernel-File トレースで確かめた値（2026-09-28）。
	c.handleETWEvent(auditEvent(26, 5151, map[string]string{"FilePath": ntFor(t, del)}))
	c.handleETWEvent(auditEvent(27, 6161, map[string]string{"FilePath": ntFor(t, ren)}))

	if _, pid, ok := takeFileOpNow(fileOpDelete, del); !ok || pid != 5151 {
		t.Errorf("**ETW の削除が棚に入っていません**（ok=%v pid=%d）。"+
			"イベント番号か FilePath の読み方が違います", ok, pid)
	}
	if _, pid, ok := takeFileOpNow(fileOpRename, ren); !ok || pid != 6161 {
		t.Errorf("**ETW の名前変更が棚に入っていません**（ok=%v pid=%d）", ok, pid)
	}
	// 作成の棚には入らないこと（入れば作成を削除者で説明してしまう）
	if _, _, ok := takeFileActorNow(del); ok {
		t.Error("削除の ETW イベントが**作成の棚**に入っています")
	}
}

// ★**ある操作の控えで、別の操作を説明しないこと。**
//
// 作成者を削除者として、削除者を名前変更者として報告してはならない。
// 触った操作が違えば、触った人も違いうる。
func TestAKindOfRecordNeverExplainsAnotherKind(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\same-path.txt`
	nt := ntFor(t, p)

	recordFileOp(fileOpDelete, nt, 111, false)
	if _, _, ok := takeFileOpNow(fileOpRename, p); ok {
		t.Error("**削除の控えで名前変更を説明しました**")
	}
	recordFileActor(nt, 222)
	if _, pid, ok := takeFileOpNow(fileOpDelete, p); !ok || pid != 111 {
		t.Errorf("削除は削除の控えで引けるはず（ok=%v pid=%d）。作成の控え（222）を拾っていませんか", ok, pid)
	}
	recordFileOp(fileOpDelete, nt, 333, false)
	if _, pid, ok := takeFileActorNow(p); !ok || pid != 222 {
		t.Errorf("作成は作成の控えで引けるはず（ok=%v pid=%d）。削除の控え（333）を拾っていませんか", ok, pid)
	}
}

// 控えが遅れて届いた削除も、待ってから実行主体を付けて送ること。
func TestADeferredDeleteIsAttributedWhenTheRecordArrivesLate(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\late-delete.txt`
	nt := ntFor(t, p)

	d := newFileActorDeferrer()
	var got emitted
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.run(ctx, got.emit)

	if !d.offerOp(collector.FileEvent{Path: p, Action: "delete"}, fileOpDelete, time.Now()) {
		t.Fatal("空の待ち行列に入りませんでした")
	}
	time.Sleep(30 * time.Millisecond)
	recordFileOp(fileOpDelete, nt, 4343, false)

	evts := got.wait(t, 1, time.Second)
	if evts[0].PID != 4343 {
		t.Fatalf("遅れて届いた削除の控えを引き当てていません（pid=%d）", evts[0].PID)
	}
}

// ★★**`op_matched` の内訳が出ること。**
//
// 待ち行列で待ってから当たった分（`op_matched_late`）と、通知の瞬間に当たった分を
// **区別できて初めて意味がある**。`fileActorMatchedLate` は `item.op == 0` で
// 囲まれていたため作成しか数えておらず、ops の内訳は実績行から引き算で出せなかった
// （`op_expired` が無かったときと同じ形の穴。#1462）。
//
// **挙動は変えない。** 数えるところだけを見る検査である。
func TestALateMatchedFileOpIsCountedSeparatelyFromAnImmediateOne(t *testing.T) {
	setupFileOps(t)
	const late, now = `C:\Users\test\late-count.txt`, `C:\Users\test\now-count.txt`
	ntLate, ntNow := ntFor(t, late), ntFor(t, now)

	// (1) 通知の瞬間に当たった削除 —— **内数には入らない**。
	recordFileOp(fileOpDelete, ntNow, 1212, false)
	lateBefore, matchedBefore := fileOpMatchedLate.Load(), fileOpMatched.Load()
	if _, pid, ok := takeFileOpNow(fileOpDelete, now); !ok || pid != 1212 {
		t.Fatalf("即時の引き当てが外れました（ok=%v pid=%d）", ok, pid)
	}
	if n := fileOpMatched.Load() - matchedBefore; n != 1 {
		t.Fatalf("op_matched が %d 増えました（1 を期待）", n)
	}
	if n := fileOpMatchedLate.Load() - lateBefore; n != 0 {
		t.Errorf("**通知の瞬間に当たった削除を op_matched_late に %d 件数えています**（0 を期待）。"+
			"内数が全体と同じになり、内訳の意味が消えます", n)
	}

	// (2) 待ち行列で待ってから当たった削除 —— **内数に 1 件入る**。
	lateBefore, matchedBefore = fileOpMatchedLate.Load(), fileOpMatched.Load()
	createLateBefore := fileActorMatchedLate.Load()
	d := newFileActorDeferrer()
	var got emitted
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.run(ctx, got.emit)

	if !d.offerOp(collector.FileEvent{Path: late, Action: "delete"}, fileOpDelete, time.Now()) {
		t.Fatal("空の待ち行列に入りませんでした")
	}
	time.Sleep(30 * time.Millisecond)
	recordFileOp(fileOpDelete, ntLate, 3434, false)

	evts := got.wait(t, 1, time.Second)
	if evts[0].PID != 3434 {
		t.Fatalf("遅れて届いた削除の控えを引き当てていません（pid=%d）", evts[0].PID)
	}
	if n := fileOpMatched.Load() - matchedBefore; n != 1 {
		t.Fatalf("op_matched が %d 増えました（1 を期待）", n)
	}
	if n := fileOpMatchedLate.Load() - lateBefore; n != 1 {
		t.Errorf("**待ってから当たった削除が op_matched_late に %d 件しか入りません**（1 を期待）。"+
			"内訳が出せないと、ops を待たせる意味がどれだけあるかを実績行から読めません", n)
	}
	// 作成側の `matched_late` の意味は変えない（作成だけを数え続ける）。
	if n := fileActorMatchedLate.Load() - createLateBefore; n != 0 {
		t.Errorf("ops が作成側の matched_late を %d 件増やしました（0 を期待）。"+
			"**実績行の matched_late は作成の数字として読まれている**", n)
	}
}

// ★**引けない削除（移動元など）は、短い期限で実行主体なしのまま送ること。**
//
// ここで作成と同じ 3 秒を待つと、原理的に引けないもののために送信が遅れる。
// 外れは 1 件だけ数える。
func TestAnUnmatchableDeleteIsSentAfterTheShortWindow(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\moved-away.txt`
	ntFor(t, p)
	missedBefore := fileOpMissed.Load()

	d := newFileActorDeferrer()
	var got emitted
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.run(ctx, got.emit)

	offered := time.Now()
	d.offerOp(collector.FileEvent{Path: p, Action: "delete"}, fileOpDelete, offered)

	evts := got.wait(t, 1, 2*time.Second)
	if evts[0].PID != 0 || evts[0].Username != "" {
		t.Errorf("控えが無いのに実行主体が付いています: pid=%d", evts[0].PID)
	}
	got.mu.Lock()
	elapsed := got.at[0].Sub(offered)
	got.mu.Unlock()
	if elapsed >= fileActorRetryWindow {
		t.Errorf("削除を作成と同じ長さ（%v）待たせています（実際 %v）。"+
			"**引けないもののために送信が遅れます**", fileActorRetryWindow, elapsed)
	}
	if n := fileOpMissed.Load() - missedBefore; n != 1 {
		t.Errorf("op_missed が %d 増えました（1 を期待）", n)
	}
}

// 監視ルートの外の削除は控えないこと（作成と同じ絞り込み）。
func TestFileOpsOutsideWatchedRootsAreNotRecorded(t *testing.T) {
	setupFileOps(t)
	const inside, outside = `C:\Users\test\in.txt`, `C:\Windows\Temp\out.txt`
	ntIn, ntOut := ntFor(t, inside), ntFor(t, outside)
	setFileActorRoots([]string{`C:\Users`})

	recordFileOp(fileOpDelete, ntIn, 1, false)
	recordFileOp(fileOpDelete, ntOut, 2, false)

	if _, _, ok := takeFileOpNow(fileOpDelete, inside); !ok {
		t.Error("監視ルートの中の削除が控えられていません")
	}
	if _, _, ok := takeFileOpNow(fileOpDelete, outside); ok {
		t.Error("**監視ルートの外の削除を控えています**（棚を無駄に使います）")
	}
}

// ★★**期限切れが会計から消えないこと。**
//
// `takeFileOpNow` は期限切れを ok=true（引けた扱い）で返しながら、長らく
// **どのカウンタも増やしていなかった**。そのため op_matched + op_missed が
// RDCW の削除・名前変更の件数に一致せず、差が黙って消えていた。付与率 41%
// （削除・2026-10-13 実測）の内訳を実績行から引き算で出せなかったのはこれが原因。
//
// 振る舞いは変えない（期限切れは従来どおり主体なしで送る）。数えるだけ。
func TestAnExpiredFileOpRecordIsCounted(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\expired.txt`
	key := fileOpKey{kind: fileOpDelete, path: lookupKeyFor(p)}

	fileOpMu.Lock()
	fileOps[key] = fileActorEntry{pid: 777, at: time.Now().Add(-2 * fileActorTTL)}
	fileOpMu.Unlock()

	expiredBefore, matchedBefore := fileOpExpired.Load(), fileOpMatched.Load()
	name, pid, ok := takeFileOpNow(fileOpDelete, p)

	if !ok {
		t.Error("期限切れは ok=true で返すこと（引き直しても若返らない）")
	}
	if name != "" || pid != 0 {
		t.Errorf("期限切れの控えから実行主体を返しています（name=%q pid=%d）。"+
			"**古い控えで新しい操作を説明してはならない**", name, pid)
	}
	if n := fileOpExpired.Load() - expiredBefore; n != 1 {
		t.Errorf("op_expired が %d 増えました（1 を期待）。"+
			"**数えないと、期限切れが会計から消えて内訳が出せない**", n)
	}
	if n := fileOpMatched.Load() - matchedBefore; n != 0 {
		t.Errorf("期限切れを op_matched に %d 件数えています（0 を期待）", n)
	}
}

// ─── 棚の深さ（実測のバーストを写す） ─────────────────────────────────────

// 実測のバースト（`docs/results/live-20261008-windows-file-actor-shelf-overflow.md`
// の 9-3。2026-10-16〜18 の 70.33 時間、ENDPOINT-01）から取った数字。
//
// **検査の目標は実測のレートであって、`fileOpMax` の値ではない。** 定数から
// 逆算すると、上限をいくつにしても通る検査になる（守りたい性質が消える）。
const (
	// ピーク 52,459 件 / 23.9 秒 = 2,186 件/秒。
	opBurstPeakPerSec = 2186
	// 引きに来るのは `fileOpRetryWindow`（**本番は 2.5 秒**。順 25 で 1 秒から
	// 延ばした）ぶん遅れる。その間棚に居続ける件数がこれ。`setupFileOps` は
	// 待ちを 150ms に縮めるので、ここは縮んだ変数ではなく**本番の窓から
	// 数えた件数**を直接書く。
	//
	// ★**窓を変えたらこの数も変わる。** 2,186 件/秒 × 2.5 秒 = 5,465 件。
	// 上限 8192 はこれを上回っているので、**窓を 2.5 秒にしても棚は足りる**
	// —— それをこの検査が実際に流して確かめる。
	opBurstInFlight = opBurstPeakPerSec * 5 / 2
	// バーストは 23.9 秒続いた。全部は流さず「同時に抱える量の 1.5 倍」。
	// **通す総量ではなく同時に抱える量が上限を決める**ので、総量を増やしても
	// 結論は変わらない。抱える量から導いているので、窓を変えても追随する。
	opBurstTotal = opBurstInFlight * 3 / 2
)

// ★★**実測のバーストのレートで流しても、付与が落ちないこと。**
//
// 70.33 時間の実測（9-3）で、10 分区間 422 のうち **1 区間だけ**棚が溢れた。
// その区間に記録した 53,627 件のうち **52,459 件（97.8%）を押し出し**、
// **その区間の付与率は 2.41%** に落ちた（同じ端末の他の時間は 41.14%、
// 押し出しゼロのもう 1 台は 40.55%）。2 台の 5.5 ポイント差はまるごとこの
// 10 分で説明が付いた —— **天井ではない原因として初めて見つかったもの**である。
//
// ここはその形を写す: **一定レートで控えが積まれ、引きに来るのが
// `fileOpRetryWindow` ぶん遅れている**。棚がその窓ぶんを抱えられないと、
// 引きに来たときには最古（＝これから引く分）が押し出されている。
//
// **`held` が上限に達するだけでは落とさない。** それ自体は無害で、24 時間の
// 実測がそう言っている（`TestAFullFileOpShelfIsHarmlessUntilItEvicts`）。
// ここが見るのは**押し出しが起きたあと引き当てが落ちること**。
//
// ★★**この検査が守るのは機構であって、実機の付与率ではない。** 実機で両条件を
// 測ると（2026-11-03、doc 10-5）押し出しは 1,257 → 0 になったが、区間の付与率は
// 2.29% → 1.63% で**上がらなかった**。バーストで効いているのは棚ではなく、
// ETW がそもそも運んでいない分（RDCW の削除の 72%）と待ち行列の溢れである。
// **ここが緑であることを「付与率が保たれている」と読まないこと。**
//
// ★★**後の実測で母集団が変わった（2026-11-23、doc 32 節）。** 同じ処方の
// バーストで `op_recorded` が +121 → **+54,308**、付与率は 0.47〜0.52% →
// **92.9〜98.1%**。**上の 2 行は当時の実測として正しい**が、**「72%」と
// 「待ち行列の溢れ」をこの検査の説明として持ち越さないこと** —— いまの版では
// 待ち行列は溢れず（`op_overflow` +0）、押し出しは棚側に出ている
// （`op_evicted` +20,290 / +24,986）。
//
// ★**この検査の目標は変わらない。** 守っているのは**機構**（押し出しが
// 起きたあと引き当てが落ちること）であって、実機の付与率ではない。
// **レートの根拠（2,186 件/秒）は 9-3 の母集団の値**なので、新しい母集団で
// 測り直すときはそこから直す。
//
// ★★**流し終えるまでの実時間を閾値にしない。** 以前はここに
// 「控えの期限（`fileActorTTL` = 5 秒）より長くかかったら前提が崩れている」
// という番人を置いていた。これは**正しい実装のまま落ちる** —— 8,197 件を流す
// 費用は機械の負荷で決まり、実測 (2026-11-10〜11、この機) で **16.4041087s**
// かかって発火した（そのときパッケージ全体が 100 秒かかっていた）。番人を
// 緩めても同じ形は残る（遅い機械では期限切れが本当に起きるので、番人を外すと
// `attributed` の方が落ちる）。
//
// なので**期限そのものを測る区間から外す**。`fileActorTTL` を 1 時間にすれば
// 控えは何秒かかっても若返ったままで、押し出し（＝棚の深さ）だけが
// `attributed` を動かす。**本番の 5 秒は変えていない**し、守りたい性質
// （棚が実測ピークの窓ぶんを抱えられること）は 1 文字も緩めていない ——
// むしろ期限切れという逃げ道が無くなるので、判定は厳しくなる。
// 「期限切れで落ちたのではない」は、件数（`fileOpExpired`）で直接見る。
func TestAFileOpBurstAtTheMeasuredPeakKeepsItsAttribution(t *testing.T) {
	setupFileOps(t)

	savedTTL := fileActorTTL
	fileActorTTL = time.Hour
	t.Cleanup(func() { fileActorTTL = savedTTL })

	dos := func(i int) string { return fmt.Sprintf(`C:\Users\test\burst\%06d.tmp`, i) }
	if dosPathToNT(dos(0)) == dos(0) {
		t.Skip("このホストでは C: の NT パスを引けません")
	}

	// バーストの出どころは 1 プロセス（Visual Studio のインストーラ）。
	// PID を揃えるのは `usernameForPID` のキャッシュを効かせるためでもある。
	const pid = 4242
	evictedBefore, expiredBefore := fileOpEvicted.Load(), fileOpExpired.Load()

	attributed := 0
	take := func(i int) {
		if _, got, ok := takeFileOpNow(fileOpDelete, dos(i)); ok && got == pid {
			attributed++
		}
	}
	started := time.Now()
	for i := 0; i < opBurstTotal; i++ {
		recordFileOp(fileOpDelete, dosPathToNT(dos(i)), pid, false)
		if i >= opBurstInFlight {
			take(i - opBurstInFlight)
		}
	}
	for i := opBurstTotal - opBurstInFlight; i < opBurstTotal; i++ {
		take(i)
	}

	// 期限は 1 時間にしてあるので、**何秒かかっても**期限切れは出ないはず。
	// 出たなら落ちた理由が棚の深さではないので、そう言う（経過ではなく件数で）。
	if n := fileOpExpired.Load() - expiredBefore; n != 0 {
		t.Fatalf("期限切れが %d 件出ました（期限は %v にしてあります）。"+
			"この検査は棚の深さを見るもので、期限切れは別の話です。"+
			"流し終えるまで %v", n, fileActorTTL, time.Since(started))
	}
	t.Logf("%d 件を流し終えるまで %v（期限 %v ／棚 %d ／同時に抱える %d 件）",
		opBurstTotal, time.Since(started), fileActorTTL, fileOpMax, opBurstInFlight)

	if attributed != opBurstTotal {
		t.Errorf("バースト %d 件のうち引き当てられたのは %d 件（付与率 %.2f%%）。"+
			"押し出し %d 件。**棚（fileOpMax = %d）が %d 件/秒 の窓ぶん（%d 件）を"+
			"抱えられていません。** 実測ではこれで区間の付与率が 2.41%% に落ちた"+
			"（doc 9-3）。上限はピーク × fileOpRetryWindow より大きく取ること。"+
			"窓を延ばしたのにここが落ちたなら、**上限を上げるか窓を戻すかの判断**である",
			opBurstTotal, attributed, 100*float64(attributed)/float64(opBurstTotal),
			fileOpEvicted.Load()-evictedBefore, fileOpMax, opBurstPeakPerSec, opBurstInFlight)
	}
}

// 棚が上限まで埋まるだけなら無害 —— 押し出していなければ付与は落ちない。
//
// 24 時間の実測（8 節、2 台）で `held` は上限に張り付いていた（中央値 423・
// p90 893・最大 1024／1023）のに `op_evicted` は両機ともゼロで、付与率は
// 40.35% / 40.60% のままだった。満杯の枝がまず TTL 掃除を走らせ、毎回それで
// 足りていたからである。
//
// ★**だから「埋まること」を落とす検査にしてはならない。** 上限を上げる根拠は
// 押し出し（`TestAFileOpBurstAtTheMeasuredPeakKeepsItsAttribution`）であって、
// 満杯そのものではない。
func TestAFullFileOpShelfIsHarmlessUntilItEvicts(t *testing.T) {
	setupFileOps(t)

	dos := func(i int) string { return fmt.Sprintf(`C:\Users\test\full\%06d.tmp`, i) }
	if dosPathToNT(dos(0)) == dos(0) {
		t.Skip("このホストでは C: の NT パスを引けません")
	}
	const pid = 5252
	evictedBefore := fileOpEvicted.Load()

	for i := 0; i < fileOpMax; i++ {
		recordFileOp(fileOpDelete, dosPathToNT(dos(i)), pid, false)
	}

	fileOpMu.Lock()
	held := len(fileOps)
	fileOpMu.Unlock()
	if held != fileOpMax {
		t.Fatalf("控えが %d 件です（上限ちょうどの %d を期待）。この検査は"+
			"「満杯だが押し出していない」状態を作れていません", held, fileOpMax)
	}
	if n := fileOpEvicted.Load() - evictedBefore; n != 0 {
		t.Errorf("上限ちょうどで %d 件押し出しています（0 を期待）", n)
	}

	attributed := 0
	for i := 0; i < fileOpMax; i++ {
		if _, got, ok := takeFileOpNow(fileOpDelete, dos(i)); ok && got == pid {
			attributed++
		}
	}
	if attributed != fileOpMax {
		t.Errorf("満杯の棚から引き当てられたのは %d / %d 件。**上限に達すること自体は"+
			"無害でなければならない**（実測 24 時間で `held` は上限・`op_evicted` は 0・"+
			"付与率 40%% だった）", attributed, fileOpMax)
	}
}

// ★★**標本の門は時間と件数の 2 つ。どちらかが開けば出す。**
//
// 時間だけで間引くと**バーストを構造的に落とす**。実測 (2026-10-15, ENDPOINT-01):
// 外れは平均 4.2 件/分あったのに、標本 324 件は 61.5 秒間隔で毎回同じもの
// （SSM Agent が毎分 1 つ消す一時ファイル）に当たり、バースト側の内訳は
// 1 件も入らなかった。作成側は逆の失敗（件数で間引いて沈黙した）を踏んで
// 件数→時間に移したが、正解は両方だった。
func TestFileOpMissSampleOpensOnEitherTimeOrCount(t *testing.T) {
	resetOpMissSampler(t)

	base := time.Now()
	if !sampledOpMiss(base, 1) {
		t.Fatal("最初の外れが標本になりません。**1 件目は必ず出すこと**（起動直後の外れが消える）")
	}

	// 定常（件数が伸びない）: 時間の門が開くまで出さない。
	if sampledOpMiss(base.Add(fileOpMissSampleEvery-time.Second), 5) {
		t.Errorf("間隔（%v）の内側で、件数も伸びていないのに標本を出しています", fileOpMissSampleEvery)
	}
	if !sampledOpMiss(base.Add(fileOpMissSampleEvery+time.Second), 6) {
		t.Errorf("間隔（%v）を越えても標本が出ません（定常が沈黙する）", fileOpMissSampleEvery)
	}

	// ★バースト: 時間の門が閉じていても、件数の門で出すこと。
	resetOpMissSampler(t)
	if !sampledOpMiss(base, 1) {
		t.Fatal("1 件目が出ません")
	}
	burstAt := base.Add(fileOpMissSampleFloor + 10*time.Millisecond)
	if !sampledOpMiss(burstAt, 1+fileOpMissSampleEveryN) {
		t.Errorf("**バーストが標本に入りません。** 1 秒で %d 件外れても、時間の門（%v）が"+
			"閉じていると落ちる —— これが実測で踏んだ失敗そのもの",
			fileOpMissSampleEveryN, fileOpMissSampleEvery)
	}

	// 床（1 秒）: 件数が伸びても、毎秒 1 行より増やさない。
	resetOpMissSampler(t)
	if !sampledOpMiss(base, 1) {
		t.Fatal("1 件目が出ません")
	}
	if sampledOpMiss(base.Add(fileOpMissSampleFloor/2), 1+10*fileOpMissSampleEveryN) {
		t.Errorf("床（%v）の内側で標本を出しています。毎秒数百件の外れでログが埋まります",
			fileOpMissSampleFloor)
	}
}

// ★**標本は、どちらの門で開いたかと前の標本からの経過を自分で言うこと。**
//
// 以前は `missed_total` の差 >= 50 を「件数の門＝バースト」と読んでいた。
// しかし件数の門は**累計**で開くので、定常が 1 分に 50 件を超える端末では
// **バーストが無くても**開く（1 秒に 1 件の定常だけで、50 秒ごとの標本が
// 全部「バースト」と読まれた）。門は標本が名乗り、バーストかどうかは
// レート（差 / 経過）で読む。
func TestFileOpMissSampleReportsWhichGateOpened(t *testing.T) {
	resetOpMissSampler(t)
	base := time.Now()

	if gate, since := shouldSampleOpMissAt(base, 1); gate != opMissGateFirst || since != 0 {
		t.Fatalf("最初の外れ: gate=%q since=%v（first と 0 のはず）", gate, since)
	}

	// 定常 1 秒に 1 件（バースト無し）。50 件目で件数の門が開く —— ここで
	// 「バースト」と決めつけないよう、門と経過を返すこと。
	var gate string
	var since time.Duration
	for i := 1; i <= fileOpMissSampleEveryN; i++ {
		gate, since = shouldSampleOpMissAt(base.Add(time.Duration(i)*time.Second), uint64(1+i))
		if gate != opMissGateNone {
			break
		}
	}
	if gate != opMissGateCount {
		t.Fatalf("1 秒に 1 件の定常で、50 件目の標本が gate=%q です（count のはず）", gate)
	}
	if since != time.Duration(fileOpMissSampleEveryN)*time.Second {
		t.Errorf("since_last が %v です（%v のはず）。レート＝差/経過が読めません",
			since, time.Duration(fileOpMissSampleEveryN)*time.Second)
	}

	// 時間の門。件数が伸びていなくても 1 分で開き、gate=time を名乗る。
	last := base.Add(time.Duration(fileOpMissSampleEveryN) * time.Second)
	if gate, since := shouldSampleOpMissAt(last.Add(fileOpMissSampleEvery), 1+fileOpMissSampleEveryN+1); gate != opMissGateTime || since != fileOpMissSampleEvery {
		t.Errorf("時間の門: gate=%q since=%v（time と %v のはず）", gate, since, fileOpMissSampleEvery)
	}
}

// 外れは標本に選ばれなくても必ず数えること（件数と標本は別の話）。
func TestEveryFileOpMissIsCountedEvenWhenNotSampled(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	// 直前に標本を出したことにして、以降の標本を抑える（件数の門も閉じるよう
	// 累計も合わせる）。
	opMissSampleMu.Lock()
	lastOpMissSampleAt, lastOpMissSampleTotal = time.Now(), fileOpMissed.Load()
	opMissSampleMu.Unlock()

	before := fileOpMissed.Load()
	for i := 0; i < 3; i++ {
		noteFileOpMiss(fileOpDelete, lookupKeyFor(`C:\Users\test\x.txt`), `C:\Users\test\x.txt`)
	}
	if n := fileOpMissed.Load() - before; n != 3 {
		t.Errorf("op_missed が %d 増えました（3 を期待）。間引きは標本だけに効くこと", n)
	}
}

// ★「あとから控えが来たか」が、**来た場合だけ** true になること。
//
// これが true なら ETW が遅れて来ている（待ちを延ばせば取れる）、false なら
// ETW がその操作を運んでいない（移動元の削除など、原理的に引けない側）。
// 作成側で競合を突き止めたのと同じ道具。
func TestRecordedAfterOpOnlyCountsRecordsThatArriveLater(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\late.txt`
	key := lookupKeyFor(p)
	nt := ntFor(t, p)

	// まだ何も来ていない → false
	if later, _ := recordedAfterOp(fileOpDelete, key, time.Now()); later {
		t.Error("控えが無いのに recorded_later=true です")
	}

	missAt := time.Now()
	time.Sleep(2 * time.Millisecond)
	recordFileOp(fileOpDelete, nt, 8888, false)

	later, lag := recordedAfterOp(fileOpDelete, key, missAt)
	if !later {
		t.Error("**あとから来た控えを見落としています。** これが見えないと、" +
			"待ちが短いだけなのか原理的に引けないのかを区別できません")
	}
	if lag <= 0 {
		t.Errorf("遅れが %v です（正の値を期待）", lag)
	}

	// 外した時刻より**前**の控えは数えない（それがあったなら外れていない）。
	if later, _ := recordedAfterOp(fileOpDelete, key, time.Now()); later {
		t.Error("外れた時刻より前の控えを「あとから来た」と数えています")
	}
}

// 呼び手は 2 つ（RDCW の通知ループと deferrer のワーカー）で、`total` の採番は
// `opMissSampleMu` の外。**先に採番した側が後から錠を取る**ことがある。
//
// 素朴に `total - lastOpMissSampleTotal` を取ると uint64 で下位桁あふれし、
// `since >= 50` が無条件に成り立つ。バーストでもないのに `gate="count"` の
// 標本が出て、`missed_total` が巻き戻り、次の `since` まで狂う。
// **計測器が嘘をつく経路**なので、順序が逆のものは数えずに捨てる。
func TestAnOutOfOrderMissIsNotCountedAsABurst(t *testing.T) {
	resetOpMissSampler(t)
	base := time.Now()

	if gate, _ := shouldSampleOpMissAt(base, 100); gate != opMissGateFirst {
		t.Fatalf("最初の外れ: gate=%q（first のはず）", gate)
	}

	// 採番が 99 の呼び手が、100 の呼び手より後に錠を取った。経過は床を超えて
	// いる（錠待ちで 1 秒以上空くことはありうる）ので、床では防げない。
	gate, since := shouldSampleOpMissAt(base.Add(2*time.Second), 99)
	if gate != opMissGateNone {
		t.Errorf("順序が逆の外れで gate=%q since=%v（none のはず）。"+
			"下位桁あふれで偽のバーストが出ています", gate, since)
	}

	// 巻き戻っていないこと。巻き戻ると次の `since` が過大になり、
	// 本物ではない件数の門が開く。
	opMissSampleMu.Lock()
	got := lastOpMissSampleTotal
	opMissSampleMu.Unlock()
	if got != 100 {
		t.Errorf("lastOpMissSampleTotal が %d です（100 のはず）。基準が巻き戻りました", got)
	}

	// 正しい順序はこれまでどおり開く（捨てすぎていないこと）。
	if gate, _ := shouldSampleOpMissAt(base.Add(fileOpMissSampleEvery+time.Second), 101); gate != opMissGateTime {
		t.Errorf("順序どおりの外れで gate=%q（time のはず）。捨てすぎです", gate)
	}
}

// ─── NameDelete(11) / NameCreate(10) ──────────────────────────────────────
//
// この 3 つが、`FILENAME`(0x10) を足したときに**誤った主体を報告しない**ための
// 条件そのもの。根拠は実機の ETW 採取
// （`docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の 12-2 /
// 12-5。費用は 15 節）。
//
// ★**イベント番号は実測値をそのまま書く。** 定数（`kernelFileEventNameDelete`）を
// 使うと、定数を取り違えたときに検査も同じ番号を送って通る（同じ理由で
// 26 / 27 もそうしてある）。10 / 11 は capture 7（2026-11-03、ENDPOINT-01）の値。

// ★★**純粋な削除の 11 は System(pid 4) が出す。控えてはならない。**
//
// 控えると、削除していないプロセス（System）を削除者として報告する。
// 21 観察中 19 がこれなので、例外ではなく既定の経路である。
func TestNameDeleteFromSystemIsNotRecordedAsTheDeleter(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\system-unlinked.txt`
	c := &ETWPipeCollector{}

	c.handleETWEvent(auditEvent(11, 4, map[string]string{"FileName": ntFor(t, p)}))

	if _, pid, ok := takeFileOpNow(fileOpDelete, p); ok {
		t.Errorf("**System(pid 4) の NameDelete が棚に入っています**（pid=%d）。"+
			"削除していないプロセスを削除者として報告します", pid)
	}
	// 作成の棚にも入らないこと（別の操作を別の棚で説明してしまう）。
	if _, _, ok := takeFileActorNow(p); ok {
		t.Error("NameDelete が**作成の棚**に入っています")
	}
}

// ★★**同じパスに 26 が来ていたら、あとから来る 11 で上書きしないこと。**
//
// 実測では 11 は 26 の約 285ms **後**に届き、しかもその主体は System である。
// 無条件に上書きすると、**本人を運んできた 26 を pid 4 が潰す** ——
// つまりキーワードを足したことで、いま当たっている分が壊れる。
func TestNameDeleteNeverOverwritesADeletePathRecord(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\deleted-then-unlinked.txt`
	nt := ntFor(t, p)
	c := &ETWPipeCollector{}

	c.handleETWEvent(auditEvent(26, 7171, map[string]string{"FilePath": nt}))
	// 本人が出した 11 でも上書きしない。**先に来た 26 の方が実体の削除**で、
	// 11 は名前が外れたことしか言っていない。
	c.handleETWEvent(auditEvent(11, 9999, map[string]string{"FileName": nt}))

	_, pid, ok := takeFileOpNow(fileOpDelete, p)
	if !ok || pid != 7171 {
		t.Errorf("26 の控えが 11 で潰れました（ok=%v pid=%d、7171 のはず）", ok, pid)
	}
}

// ★**鍵が空なら 11 で埋める。** ここが拾いたかったもの ——
// ディレクトリをまたぐ移動の「移動元の消滅」は 26 にも 27 にも出ず、
// 11 だけが運ぶ。しかもその主体は本人である（12-2 の 4 段目）。
func TestNameDeleteFillsTheKeyWhenNothingHasIt(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\tmp\moved-away.txt`
	c := &ETWPipeCollector{}

	c.handleETWEvent(auditEvent(11, 4860, map[string]string{"FileName": ntFor(t, p)}))

	_, pid, ok := takeFileOpNow(fileOpDelete, p)
	if !ok || pid != 4860 {
		t.Errorf("**移動元の消滅が控えられていません**（ok=%v pid=%d、4860 のはず）。"+
			"11 のパスは FilePath ではなく FileName に入る", ok, pid)
	}
}

// ★**10（NameCreate）はどの棚にも入れないこと。**
//
// 足し忘れると `FileName` を持つイベントとして**作成の棚**へ落ちる。
// 実機では害は「無駄」ではなく量である: 棚へ入る候補が 60 秒あたり
// 464,241 → 1,042,434 件になった（15 節。監視ルートの中なら 4,096 の棚を
// その勢いで押す）。作成の主体は 12 / 30 から既に控えており、10 は同じ鍵を
// もう一度書くだけである。
func TestNameCreateIsRecordedOnNeitherShelf(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\appeared.txt`
	c := &ETWPipeCollector{}

	c.handleETWEvent(auditEvent(10, 5252, map[string]string{"FileName": ntFor(t, p)}))

	if _, _, ok := takeFileActorNow(p); ok {
		t.Error("**NameCreate が作成の棚に入っています。** 作成は 12 / 30 で控えており、" +
			"ここを通すと棚の勢いが倍になります")
	}
	if _, _, ok := takeFileOpNow(fileOpDelete, p); ok {
		t.Error("NameCreate が削除の棚に入っています")
	}
}

// ★**購読しているキーワードに FILENAME が入っていること。**
//
// 上の 4 つは受け口の振る舞いしか見ない。マスクに 0x10 が無ければ
// **10 / 11 はそもそも届かない**ので、4 つとも緑のまま棚は空になる。
// 16 進を目で読まず `&` で確かめる（2 日失った取り違えは 12-6 に記録）。
func TestTheSubscriptionAsksForFilenameEvents(t *testing.T) {
	// ★**`establishETW` が渡す値そのもの**（`pipeMatchAnyKeyword`）を読む。
	// ここで同じ式を書き直すと、購読側から 0x10 を落としても緑のままになる ——
	// 実測で踏んだ（その注記は `pipeMatchAnyKeyword` にある）。
	want := uint64(pipeMatchAnyKeyword)
	if keywordFileName != 0x10 {
		t.Errorf("keywordFileName=0x%x（KERNEL_FILE_KEYWORD_FILENAME は 0x10）", keywordFileName)
	}
	if want&keywordFileName == 0 {
		t.Fatalf("購読マスク 0x%x に FILENAME(0x10) が入っていません。"+
			"**NameDelete(11) は届かず、移動元の消滅は拾えません**", want)
	}
	if want != 0x1c90 {
		t.Errorf("購読マスクが 0x%x です（0x1c90 のはず）。"+
			"費用を測ったのはこのマスクで、ビットを増やすと測り直しが要ります", want)
	}
}

// ★**ルート外で捨てた分が数えられていること。**
//
// これが無いと、`op_missed` が増えたときに「控えが棚に入らなかった」のと
// 「入ったが引かれる前に消えた」のを**外から分けられない**。17 節の測定が
// 実際にここで行き止まった（イベント 26 が実行主体つきで外れの 1.000 秒前に
// 届いていることまでは実機で見えたのに、棚に入ったかを言う数字が無かった）。
//
// 作成側には `fileActorSkipped` があり、op 側だけ無かった。
func TestFileOpsOutsideWatchedRootsAreCountedAsSkipped(t *testing.T) {
	setupFileOps(t)
	setFileActorRoots([]string{`C:\Users`})

	before := fileOpSkipped.Load()
	ntIn := dosPathToNT(`C:\Users\test\inside.txt`)
	ntOut := dosPathToNT(`C:\Windows\Temp\outside.txt`)
	if ntIn == `C:\Users\test\inside.txt` {
		t.Skip("このホストでは C: の NT パスを引けません")
	}

	recordFileOp(fileOpDelete, ntIn, 11, false)
	if got := fileOpSkipped.Load() - before; got != 0 {
		t.Errorf("ルート内を %d 件 skipped に数えました（0 のはず）", got)
	}
	recordFileOp(fileOpDelete, ntOut, 22, false)
	if got := fileOpSkipped.Load() - before; got != 1 {
		t.Errorf("ルート外の控えが skipped に数えられていません（+%d、1 のはず）。"+
			"これが 0 だと、外れが「棚に入らなかった」のか「入ったが消えた」のか"+
			"区別できません", got)
	}
	// 振る舞いは変えていないこと（捨てる判断そのものは従来どおり）。
	if _, _, ok := takeFileOpNow(fileOpDelete, `C:\Windows\Temp\outside.txt`); ok {
		t.Error("ルート外が棚に入っています")
	}
}

// ★★**期限は `offerOp` の時点で決まる絶対時刻で、待ち行列は FIFO。**
// だから**同時に入れた分の期限はほぼ同時に切れる** —— ワーカーが 1 件ずつ
// 窓いっぱい握るのではない。K 件入れても全部出るまでは**約 1 窓**であって
// K×窓 ではない。
//
// ★**この検査は、一度書いた誤ったモデルを否定するために在る。**
// 「ワーカーは 1 本で 1 件ずつ最大 3 秒握る」（doc 3-a）から
// 「控えが来ない分の処理能力は 1/窓 件/秒」と見積もったが、**実測で
// 12,652 件/秒 出た**（窓 40ms）。期限が絶対時刻だからである。
//
// 代償の見積り（doc 19-4）にこれが効く: 窓を延ばしても**待ち行列の処理能力は
// 1/3 にならない**。代わりに効くのは下の `…GetsNoRetry` の方で、
// **行列に窓より長く座った分は引き直しを 1 度も得ない**。
//
// ★★**出きるまでの実時間に上限を置かない。** 以前は窓を 150ms にして
// 「出きるまで 10 × 窓 ＝ 1.5 秒以内」を見ていた。それは 200 件を流す費用が
// この機の負荷に乗る形で、同じパッケージの
// `TestAFileOpBurstAtTheMeasuredPeakKeepsItsAttribution` が同じ向きの境界で
// 実際に落ちている。
//
// 期限は `offerOp` に渡す `now` から作られるので、**窓を答えに入れずに期限だけを
// こちらで決められる**（時計を進める必要は無い）:
//
//   - 窓を **1 時間**にする。観測する保持時間は窓とは何の関係も無くなる
//   - 200 件を**すべて同じ `now`**（= 保持したい時間 − 窓 だけ過去）で出す。
//     期限は全部**同じ絶対時刻**で、いまから `batchHold` 後に切れる
//
// 否定したいモデル（1 件ずつ窓いっぱい握る）なら、2 件目以降は 1 時間ずつ
// 握られる＝**30 秒経っても出てこない**。だから上限は「起きるはずのことが
// 起きていない」を指す緩い番人でよく、所要時間を測る必要が無い。
// 先頭が期限より**早く**手放されていないことは下限で見る（負荷は下限を
// 破らない。経過が伸びるだけ）。
func TestTheDeferredDeadlineIsAbsoluteSoABatchExpiresTogether(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	const window = time.Hour
	const batchHold = 150 * time.Millisecond
	savedW, savedPoll := fileOpRetryWindow, fileActorRetryPoll
	fileOpRetryWindow, fileActorRetryPoll = window, 10*time.Millisecond
	t.Cleanup(func() { fileOpRetryWindow, fileActorRetryPoll = savedW, savedPoll })

	d := newFileActorDeferrer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	emitted := make(chan time.Time, 512)
	go d.run(ctx, func(collector.FileEvent) { emitted <- time.Now() })

	// ★★**測る前に 1 件通して、外れ側の初期費用を払っておく。**
	// 期限切れは `noteFileOpMiss` を通り、**起動後の最初の外れは必ず**標本
	// （`slog`）になる。その 1 回目だけが重く、実測で**約 300ms** かかる
	// （以後は 1ms 未満）。それが先頭の保持時間に乗ると、**期限を見ずに即送る
	// 変異がプロセスの 1 回目だけ緑になる**（実測で 4 回中 1 回。2026-11-11）。
	//
	// この 1 件は `now` を 2 時間前にして出す（窓が 1 時間なので期限は既に
	// 切れている）ので、払うのは費用だけで待ち時間は増えない。標本の門も
	// これで閉じる —— 件数の門には 1 秒の床があるので、直後の外れは通らない。
	if !d.offerOp(collector.FileEvent{Path: `C:\Users\test\batch\warmup.tmp`, Action: "delete"},
		fileOpDelete, time.Now().Add(-2*window)) {
		t.Fatal("下ごしらえの 1 件が入りません")
	}
	select {
	case <-emitted:
	case <-time.After(30 * time.Second):
		t.Fatal("下ごしらえの 1 件が 30 秒経っても送られてきません")
	}

	// 控えは 1 件も置かない（全部が期限まで待つ側）。
	const n = 200
	offeredAt := time.Now()
	// 期限 = offeredAt + batchHold。窓が 1 時間でも、ここで決まるのは絶対時刻。
	offerNow := offeredAt.Add(batchHold - window)
	for i := 0; i < n; i++ {
		evt := collector.FileEvent{Path: fmt.Sprintf(`C:\Users\test\batch\%03d.tmp`, i), Action: "delete"}
		if !d.offerOp(evt, fileOpDelete, offerNow) {
			t.Fatalf("%d 件目で待ち行列が溢れました（上限 %d。この検査は溢れを見るものではありません）",
				i, fileActorDeferredCap)
		}
	}

	var first, last time.Time
	watchdog := time.After(30 * time.Second)
	for i := 0; i < n; i++ {
		select {
		case at := <-emitted:
			if first.IsZero() {
				first = at
			}
			last = at
		case <-watchdog:
			t.Fatalf("%d/%d 件しか出てきません（30 秒）。同じ `now` で出した %d 件の"+
				"期限は**同じ絶対時刻**なので、先頭が抜けたあとは全部期限切れで"+
				"一気に抜けるはず。1 件ずつ窓（%v）いっぱい握るようになったのなら、"+
				"代償の見積り（doc 19-4 / 20 節）を書き直す必要があります",
				i, n, n, window)
		}
	}
	t.Logf("%d 件: 先頭は出してから %v で手放され、残りは %v で出切った"+
		"（期限は全部 offer + %v。1 件ずつ窓を握るなら %v のはず）",
		n, first.Sub(offeredAt), last.Sub(first), batchHold, time.Duration(n)*window)

	if held := first.Sub(offeredAt); held < batchHold {
		t.Errorf("先頭が出してから %v で手放されました（期限は %v 後）。"+
			"**期限は offer の時点で決まる絶対時刻**という読みが崩れています",
			held, batchHold)
	}
}

// ★★**行列に窓より長く座った分は、引き直しを 1 度も得ない。**
//
// 期限は入れた時点で決まるので、ワーカーが取り出したときに既に過ぎていれば
// `settle` は最初の 1 回の引きで外し、そのまま送る。**つまり窓を延ばしても、
// 行列が詰まっているあいだに入ったものには効かない。**
//
// これが代償の本体である（19-4 の「約 17% が中位 370ms 延びる」は、行列が
// 空いているときの話）。
func TestAnItemDequeuedAfterItsDeadlineGetsNoRetry(t *testing.T) {
	setupFileOps(t)
	const window = 100 * time.Millisecond
	savedW, savedPoll := fileOpRetryWindow, fileActorRetryPoll
	fileOpRetryWindow, fileActorRetryPoll = window, 10*time.Millisecond
	t.Cleanup(func() { fileOpRetryWindow, fileActorRetryPoll = savedW, savedPoll })

	const dos = `C:\Users\test\late\gone.tmp`
	nt := ntFor(t, dos)

	d := newFileActorDeferrer()
	var got collector.FileEvent
	var mu sync.Mutex
	emitted := make(chan struct{}, 1)

	// 期限を**過去**にして入れる（行列に窓より長く座った状態と同じ）。
	item := deferredFileEvent{
		evt:      collector.FileEvent{Path: dos, Action: "delete"},
		deadline: time.Now().Add(-window),
		op:       fileOpDelete,
	}
	// 控えは**先に**置いてある。引き直しが 1 度でもあれば当たるはず。
	recordFileOp(fileOpDelete, nt, 7777, false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		d.settle(ctx, item, func(e collector.FileEvent) {
			mu.Lock()
			got = e
			mu.Unlock()
			emitted <- struct{}{}
		})
	}()
	select {
	case <-emitted:
	case <-time.After(2 * time.Second):
		t.Fatal("送られてきません")
	}
	mu.Lock()
	pid := got.PID
	mu.Unlock()

	// `settle` は期限を見る前にまず 1 回引くので、**控えが既にあれば当たる**。
	// つまり「期限切れで入ってきても 1 回は引く」のが今の振る舞いである。
	// ここが 0 になったら、延ばした窓の効きがさらに狭いということになる。
	if pid != 7777 {
		t.Errorf("期限切れで入ってきた分が、既にある控えすら引けていません（pid=%d）。"+
			"**`settle` は期限を見る前に 1 回引く約束**（13-4）が崩れています", pid)
	}
}

// waitUntil は cond が真になるまで待つ。偽のまま時間切れになったら検査を落とす。
//
// ★**所要時間を測るためではなく、次の段へ進んでよいかを知るためにある。**
// 時間切れは「この機が遅い」ではなく「起きるはずのことが起きていない」を指す
// ので、余裕を大きく取ってよい。
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s を 30 秒待っても起きません", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// fillDeferredQueue は満杯になるまで出し続け、入った件数を返す。
//
// ★`now` を**過去**にして呼ぶ。期限が既に過ぎている＝門番が抜けた瞬間に
// 流れ切る側で、窓の長さを答えに混ぜない。
func fillDeferredQueue(d *fileActorDeferrer, tag string, now time.Time) int {
	n := 0
	for i := 0; ; i++ {
		evt := collector.FileEvent{
			Path:   fmt.Sprintf(`C:\Users\test\q\%s-%07d.tmp`, tag, i),
			Action: "delete",
		}
		if !d.offerOp(evt, fileOpDelete, now) {
			return n
		}
		n++
	}
}

// ★★**待ち行列がバーストで飲める量は「上限 × 経過 / 窓」である。**
//
// 20-0 の 4 が算術で当てた代償を、機構として測る。期限は絶対時刻・行列は
// FIFO・ワーカーは 1 本なので、バーストでは次のように振る舞う:
//
//  1. 行列（`fileActorDeferredCap` = 1024）が一瞬で満杯になる
//  2. 先頭の 1 件は期限（窓）まで握られるので、そのあいだ**入る余地が無い**
//  3. 窓が過ぎると、積まれていた分は全部期限切れなので一気に抜ける
//  4. また 1024 件ぶん入る
//
// つまり**窓ごとに上限 1 杯ぶんしか飲めない**。だから溢れ始めるバーストの
// レートは **`fileActorDeferredCap` / 窓** で、1 秒なら 1,024 件/秒・
// 3 秒なら 341 件/秒 になる。**窓を 3 倍にすると、溢れ始めるレートは 1/3。**
//
// 13-3 の実測（合成のバーストで 5,213 件/秒）はどちらの閾値も超えているので、
// **1 秒でも 3 秒でも溢れる。違うのは溢れる量である。**
//
// ★**実機で窓を変えたバーストは測っていない**（docs の 21 節）。大量削除は
// 自動隔離の危険があり、機構はここで決定的に測れる。
//
// ★★**実時間で件数を数えない。** 以前はここで 900ms のあいだ `offerOp` を
// 呼べるだけ呼び、通った件数を窓の数で割っていた。それが測っていたのは
// 行列の性質ではなく**この機がその 900ms に何回ループを回せたか**で、
// `origin/main` のコードで 5 回中 4 回落ちた（2026-11-10 実測。窓あたり
// 68〜544 件で、下限の 341 を割る）。通った件数は 1026・2051・5126 と
// **1025 の倍数に量子化**していて、落ちていたのは「1 窓あたり 1025 件」が
// 崩れたからではなく、**900ms に窓が 15 回来なかった**からである。
//
// なので数えるのをやめ、**窓の開閉をこちらから決める**。期限は `offerOp` に
// 渡す `now` から作られるので、時計を進める必要はない:
//
//   - **門番**（先頭に居座る 1 件）は窓を 1 時間にして出す → 控えを置くまで
//     ワーカーの手の中に留まる＝**窓が開いたまま**
//   - **詰め物**は `now` を過去にして出す → 期限は既に過ぎており、門番が
//     抜けた瞬間に流れ切る＝**窓が閉じる**
//
// こうすると「窓が開いているあいだに入るのは上限 1 杯ぶんだけ」を、
// 出す速さに関係なく確かめられる（満杯になるまで出すだけなので、遅い機械は
// 遅いだけで答えは変わらない）。**窓の長さが開閉を決めている**ことは
// `TestTheDeferredQueueHoldsTheHeadForTheWholeRetryWindow` が別に見る。
func TestTheDeferredQueueSwallowsOneCapPerWindowInABurst(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	savedW, savedPoll := fileOpRetryWindow, fileActorRetryPoll
	fileOpRetryWindow, fileActorRetryPoll = time.Hour, 2*time.Millisecond
	t.Cleanup(func() { fileOpRetryWindow, fileActorRetryPoll = savedW, savedPoll })

	var emitted atomic.Int64
	d := newFileActorDeferrer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.run(ctx, func(collector.FileEvent) { emitted.Add(1) })

	// 期限が既に過ぎている側（詰め物用）。窓を 1 時間にしてあるので、
	// 2 時間前から数えれば必ず過去になる。
	past := time.Now().Add(-2 * time.Hour)

	const windows = 3
	total := 0
	for w := 0; w < windows; w++ {
		gate := fmt.Sprintf(`C:\Users\test\q\gate-%d.tmp`, w)
		if !d.offerOp(collector.FileEvent{Path: gate, Action: "delete"}, fileOpDelete, time.Now()) {
			t.Fatalf("窓 %d: 門番が入りません。前の窓が流れ切っていません", w)
		}
		// ★**門番がワーカーの手に渡るまで待つ。** 待たずに詰めると、行列に
		// 門番が残ったまま満杯になり、空く枠が 1 つずれる（上限ちょうどか
		// 上限 +1 かが走行ごとに変わる）。行列が空＝ワーカーが引き取った。
		waitUntil(t, fmt.Sprintf("窓 %d: 門番がワーカーに渡るの", w),
			func() bool { return len(d.q) == 0 })

		filled := fillDeferredQueue(d, fmt.Sprintf("%d", w), past)
		if filled != fileActorDeferredCap {
			t.Errorf("窓 %d: 満杯まで %d 件入りました（行列の長さは %d）。"+
				"**窓が開いているあいだに入るのは上限 1 杯ぶん**という読みが"+
				"合っていません", w, filled, fileActorDeferredCap)
		}
		// 満杯のまま、さらに出しても 1 件も入らないこと（窓はまだ開いている）。
		if extra := fillDeferredQueue(d, fmt.Sprintf("%d-extra", w), past); extra != 0 {
			t.Errorf("窓 %d: 満杯のあとさらに %d 件入りました。"+
				"**窓ごとに上限 1 杯ぶん**で止まっていません", w, extra)
		}
		// 窓が開いているあいだは 1 件も出ていないこと（門番を手放していない）。
		// ★これが無いと「期限を見ずに即送る」変異を上の 2 つが見逃す
		//   （行列は詰め手の方が速ければ満杯になりうるので）。
		if out := int(emitted.Load()); out != total {
			t.Fatalf("窓 %d: 窓が開いているのに %d 件送られています（%d 件のはず）。"+
				"**先頭は期限まで握られる**という読みが崩れています", w, out, total)
		}
		total += 1 + filled

		// 門番の控えを置いて窓を閉じる。詰め物は全部期限切れなので一気に抜ける。
		fileOpMu.Lock()
		fileOps[fileOpKey{kind: fileOpDelete, path: lookupKeyFor(gate)}] =
			fileActorEntry{pid: 4321, at: time.Now()}
		fileOpMu.Unlock()
		waitUntil(t, fmt.Sprintf("窓 %d: 積まれた %d 件が抜けるの", w, total),
			func() bool { return int(emitted.Load()) == total })
	}

	t.Logf("窓 %d 回で通った %d 件（窓あたり %d）／上限 %d",
		windows, total, total/windows, fileActorDeferredCap)
	if want := windows * (fileActorDeferredCap + 1); total != want {
		t.Errorf("窓 %d 回で通ったのは %d 件で、上限 1 杯ぶん × 窓数 ＝ %d 件では"+
			"ありません。20-0 の 4 と 21 節の代償の見立て（溢れの増分は"+
			"レートに依らず `上限 / 窓`）が崩れています", windows, total, want)
	}
}

// ★★**窓を閉じるのは `fileOpRetryWindow` であって、他の何かではない。**
//
// 上の検査は「窓が開いているあいだに入るのは上限 1 杯ぶんだけ」を、窓の長さを
// 使わずに見る。残るのは**窓の長さが開閉の間隔を決めている**という主張で、
// 20-0 の 4 の `上限 / 窓` という式はそこから出る（窓を 3 倍にすれば飲める
// レートは 1/3）。
//
// ここでは**件数ではなく経過を測る** —— 先頭が手放されるのが窓より早くないこと。
// **遅い機械では経過が伸びるだけで、下限は破られない**（件数を数える形と逆で、
// 負荷に強い）。上限は「永遠に握ったままではない」を見るだけなので緩くとる。
//
// ★★**測るあいだに下ごしらえを挟まない。** 最初に書いた形は、窓つきの門番を
// 出したあとで行列を 1,024 件まで詰め、「満杯が解けるまで」を測っていた。
// それは**詰め終わる前に窓が切れうる**（遅い機械では 1,024 件を並べるのに
// 300ms 以上かかる）—— そうなるとワーカーが詰めている最中に流し始め、
// `filled` が上限を超えて、**正しい実装のまま落ちる**。直そうとした
// 「機械の速さが答えに入る」形そのものだった（#1852 のレビュー指摘）。
//
// 行列を詰める必要は無い。**固定したいのは「先頭は期限まで握られる」**で、
// それは**1 件だけ**出して送られてくる時刻を見れば足りる（下ごしらえ 0 件）。
// 「握られているあいだ他が入れない」の方は上の検査が決定的に見ており、
// 2 つ合わせて `上限 / 窓` になる。
func TestTheDeferredQueueHoldsTheHeadForTheWholeRetryWindow(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)

	const window = 300 * time.Millisecond
	savedW, savedPoll := fileOpRetryWindow, fileActorRetryPoll
	fileOpRetryWindow, fileActorRetryPoll = window, 5*time.Millisecond
	t.Cleanup(func() { fileOpRetryWindow, fileActorRetryPoll = savedW, savedPoll })

	emitted := make(chan time.Time, 2)
	d := newFileActorDeferrer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.run(ctx, func(collector.FileEvent) {
		select {
		case emitted <- time.Now():
		default:
		}
	})

	// ★★**先に 1 件通して、外れ側の初期費用を測る前に払っておく。**
	// 期限が切れた分は `noteFileOpMiss` を通り、**起動後の最初の外れは必ず**
	// 標本（`slog`）になる。その 1 回目だけが重く、実測で**約 300ms** かかる
	// （以後は 1ms 未満）。期限のあとに乗るので `held` が窓ぶん上に伸び、
	// **期限を半分にする変異が、プロセスの 1 回目だけ緑になっていた**
	// （6 回中 1 回。2026-11-10 実測）。
	//
	// この 1 件は `now` を過去にして出す（期限は既に切れている）ので、
	// 払うのは費用だけで待ち時間は増えない。標本の門もこれで閉じるため、
	// 次の 1 件は `slog` を通らない。
	if !d.offerOp(collector.FileEvent{Path: `C:\Users\test\q\warmup.tmp`, Action: "delete"},
		fileOpDelete, time.Now().Add(-time.Hour)) {
		t.Fatal("下ごしらえの 1 件が入りません")
	}
	select {
	case <-emitted:
	case <-time.After(30 * time.Second):
		t.Fatal("下ごしらえの 1 件が 30 秒経っても送られてきません")
	}

	// 控えは置かない（＝期限まで行く側）。1 件だけ出して、送られてくるまでを測る。
	offeredAt := time.Now()
	if !d.offerOp(collector.FileEvent{Path: `C:\Users\test\q\gate.tmp`, Action: "delete"},
		fileOpDelete, offeredAt) {
		t.Fatal("1 件目が入りません")
	}

	var held time.Duration
	select {
	case at := <-emitted:
		held = at.Sub(offeredAt)
	case <-time.After(30 * time.Second):
		t.Fatalf("窓 %v のはずが 30 秒経っても送られてきません", window)
	}
	t.Logf("窓 %v ／先頭が手放されたのは出してから %v", window, held)

	if held < window {
		t.Errorf("出してから %v で手放されました（窓は %v）。"+
			"**先頭は期限まで握られる**という読みが崩れており、"+
			"20-0 の 4 の `上限 / 窓` という式の根拠が無くなります", held, window)
	}
	if held > window+10*time.Second {
		t.Errorf("出してから %v 経っても手放されませんでした（窓は %v）。"+
			"期限で手放していません", held, window)
	}
}

// ★★**`fileOpRetryWindow` が満たすべき 3 つの関係を固定する。**
//
// 順 25（doc 19-3・20・21-3 節）で 1 秒 → 2.5 秒にした。この検査は値そのものを
// 固定するのではなく、**値を選んだときの根拠が成り立っていること**を見る。
// 値を戻す・さらに延ばすのは判断だが、**どれかを壊したら黙って壊れる**ので
// ここで止める。
//
// ★`setupFileOps` を呼ばない —— あれは窓を 150ms に縮めるので、本番の値が
// 見えなくなる。
func TestTheRetryWindowStillSatisfiesWhatWeChoseItFor(t *testing.T) {
	// 1. 実測の p99 到着を覆うこと。
	//
	//    ★★**`lag_ms` は窓と直接比べてはならない。** あれは**外れを起点**に
	//    測った値で、外れが記録されるのは「通知 ＋ そのときの窓」である
	//    （19-1）。19-2 の標本は**窓 1 秒の本体**で採ったので、通知からの
	//    到着は `1,000ms + lag` —— 19-3 が「窓 W が拾えるのは lag ≤ W − 1,000」
	//    と書いているのと同じ関係である。
	//
	//    したがって p99 到着 = 1,000 + 1,478 = **2,478ms**、観測された最大の
	//    到着 = 1,000 + 1,971 = **2,971ms**。2.5 秒は p99 を（22ms の余裕で）
	//    覆い、最大だけを外す（被覆 98.9%、19-3）。
	//
	//    ★**lag とそのまま比べると壊れる**: `窓 >= 1,478ms` では窓 1.5 秒が
	//    通ってしまうが、1.5 秒が拾えるのは `lag ≤ 500ms` だけで、p99 には
	//    遠く及ばない。**守りたい性質が消える形の誤り**だった（#1824 の
	//    レビューで指摘された）。
	const (
		samplesTakenWithWindow = 1000 * time.Millisecond // 19-2 の本体の窓
		measuredP99Lag         = 1478 * time.Millisecond // 19-2、187 件
		measuredP99Arrival     = samplesTakenWithWindow + measuredP99Lag
	)
	if fileOpRetryWindow < measuredP99Arrival {
		t.Errorf("窓が %v です。19-2 の実測 p99 到着は %v"+
			"（窓 %v で採った標本の lag p99 %v ＋ その窓）なので、"+
			"これだと**実測の 1%% 以上を取りこぼす**。短くするなら 19-3 の表で"+
			"何 %% を捨てるのかを言うこと。★**lag とそのまま比べないこと** ——"+
			"lag は外れを起点に測った値で、起点が通知ではない",
			fileOpRetryWindow, measuredP99Arrival,
			samplesTakenWithWindow, measuredP99Lag)
	}

	// 2. 控えの期限より短いこと。期限を越えると、引きに来たときには
	//    `takeFileOpNow` が TTL 切れとして捨てるので、**窓を延ばした分が
	//    そのまま無駄**になる（延ばすほど付与が落ちる逆転が起きる）。
	if fileOpRetryWindow >= fileActorTTL {
		t.Errorf("窓 %v が控えの期限 %v 以上です。**引きに来たときには控えが"+
			"期限切れで捨てられている**ので、延ばした分は付与にならず送信だけが"+
			"遅れる。期限（fileActorTTL）も一緒に延ばすこと",
			fileOpRetryWindow, fileActorTTL)
	}

	// 3. 棚がピークの窓ぶんを抱えられること。21 節の算術と同じもので、
	//    `TestAFileOpBurstAtTheMeasuredPeakKeepsItsAttribution` が実際に
	//    流して確かめているが、**あちらは定数で書いた窓を使う**ので、
	//    本番の変数との食い違いはここでしか出ない。
	inFlight := int(float64(opBurstPeakPerSec) * fileOpRetryWindow.Seconds())
	if inFlight > fileOpMax {
		t.Errorf("窓 %v ではピーク %d 件/秒 で %d 件を同時に抱えることになり、"+
			"棚 %d を超える。**超えた分は押し出され、実測ではそれで区間の"+
			"付与率が 2.41%% に落ちた**（doc 9-3）。窓を延ばすなら fileOpMax も"+
			"上げること", fileOpRetryWindow, opBurstPeakPerSec, inFlight, fileOpMax)
	}

	// 4. 待ち行列が溢れ始めるレート（21-0 の 2）を数字で残す。ここは
	//    **落とさない** —— 1 秒でも既にピークで溢れており（飲めるのは 47%）、
	//    窓の選択はそこを救わないと 21 節で測ったので、閾値の低下は
	//    「悪化」ではあっても「この窓の否決理由」ではない。
	t.Logf("窓 %v: 溢れ始めるレート = %d / %.1fs = %.0f 件/秒"+
		"（1 秒なら %d。実測ピークは %d 件/秒 なのでどちらでも溢れる）",
		fileOpRetryWindow, fileActorDeferredCap, fileOpRetryWindow.Seconds(),
		float64(fileActorDeferredCap)/fileOpRetryWindow.Seconds(),
		fileActorDeferredCap, opBurstPeakPerSec)
}
