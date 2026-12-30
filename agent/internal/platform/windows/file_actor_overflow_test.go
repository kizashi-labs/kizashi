//go:build windows

package windows

import (
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// resetOpOverflowSampler は溢れの標本の門を未使用に戻し、検査の後で元に戻す。
// 累計も 0 に戻す（件数の門は `total % N` を見るので、前の検査の残りが
// 標本の出方を変える）。
func resetOpOverflowSampler(t *testing.T) {
	t.Helper()
	opOverflowSampleMu.Lock()
	savedAt := lastOpOverflowSampleAt
	lastOpOverflowSampleAt = time.Time{}
	opOverflowSampleMu.Unlock()
	savedTotal := fileOpOverflow.Load()
	fileOpOverflow.Store(0)
	t.Cleanup(func() {
		opOverflowSampleMu.Lock()
		lastOpOverflowSampleAt = savedAt
		opOverflowSampleMu.Unlock()
		fileOpOverflow.Store(savedTotal)
	})
}

// overflowCounts は 3 つを揃えて返す（母集団・分母・分子）。
func overflowCounts() (total, sampled, recorded uint64) {
	return fileOpOverflow.Load(), fileOpOverflowSampled.Load(), fileOpOverflowRecorded.Load()
}

// fullDeferrer は満杯の待ち行列を返す（`offerOp` が必ず false を返す）。
func fullDeferrer(t *testing.T) *fileActorDeferrer {
	t.Helper()
	d := newFileActorDeferrer()
	// ワーカーを回さないので、入れた分は出ていかない＝満杯のまま。
	// 期限は過去にしておく（万一流れても窓の長さが答えに入らないように）。
	if n := fillDeferredQueue(d, "ovf-fill", time.Now().Add(-time.Hour)); n != fileActorDeferredCap {
		t.Fatalf("満杯まで %d 件しか入りません（行列の長さは %d）", n, fileActorDeferredCap)
	}
	return d
}

// ★★**溢れた分のうち「待てていれば当たっていた」件数が出ること。**
//
// これが `fileActorDeferredCap` を上げるかどうかを決める唯一の数字である
// （13-5 の 3）。既にある `recorded_later` の標本は**外れとして確定したもの**を
// 見ており、**母集団が違う**（13-4）—— その 0.1% を上限として読んだのが #1731 で
// 否定された誤りの構造そのものなので、**同じ道具を流用してはいけない**。
// ★**時計を跨がない。** 期限を跨ぐ形で測ると、`noteFileOpMiss` の記録
// （実測で約 330ms）が検査用の短い期限（150ms）を食い潰し、**機械の速さが
// 答えに入る**（最初に書いた形がまさにそれで、正しい実装のまま落ちた）。
// タイマーが `fileOpRetryWindow` で張られていることは
// `TestTheOverflowSampleIsCheckedAfterTheDeferredRetryWindow` が別に見る。
func TestAnOverflowedFileOpCountsAsAttributableWhenTheRecordArrivesInTime(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	resetOpOverflowSampler(t)

	const p = `C:\Users\test\ovf-late.txt`
	nt := ntFor(t, p)
	key := lookupKeyFor(p)
	d := fullDeferrer(t)

	total0, sampled0, rec0 := overflowCounts()
	since := time.Now()
	// ★**期限は引数で渡す**（絶対時刻。`offerOp` と同じ形）。ここで
	// `fileOpRetryWindow`（検査では 150ms）を使うと、`noteFileOpMiss` の記録
	// （実測 約 330ms）のあいだに期限が過ぎ、**控えを置く暇が無い** ——
	// また「機械の速さが答えに入る」形になる。実物の経路がこの窓を使って
	// いることは `TestTheOverflowSampleIsCheckedAfterTheDeferredRetryWindow`
	// が見るので、ここでは判定の**意味**だけを固定する。
	deadline := since.Add(2 * time.Second)
	evt := collector.FileEvent{Path: p, Action: "delete"}
	if deferred := attributeFileOp(d, &evt, fileOpDelete, p, since); deferred {
		t.Fatal("満杯の待ち行列に入ってしまいました（溢れの枝を通っていません）")
	}
	if n := fileOpOverflow.Load() - total0; n != 1 {
		t.Fatalf("op_overflow が %d 増えました（1 を期待）", n)
	}
	if n := fileOpOverflowSampled.Load() - sampled0; n != 1 {
		t.Fatalf("op_overflow_sampled が %d 増えました（1 件目は必ず標本にする約束）", n)
	}

	// (1) 控えが届く前に期限が来ていたら、分子は増えない。
	if settleOpOverflowSample(fileOpDelete, key, since, deadline) {
		t.Fatal("棚が空なのに『待てていれば当たっていた』と数えました")
	}
	if n := fileOpOverflowRecorded.Load() - rec0; n != 0 {
		t.Fatalf("op_overflow_recorded が %d 増えました（0 を期待）", n)
	}

	// (2) 通知の後に控えが届いていれば、分子が増える。**これが 13-5 の 3 の答え**
	// になる数字で、既にある `recorded_later` の標本とは母集団が違う（13-4）。
	//
	// ★**時計の刻みを 1 つ跨いでから控える。** Windows の時計は粗い（約 15.6ms）
	// ので、同じ刻みに入ると `recordedAfterOp` の `After` が false になる
	// （`file_actor_overflow.go` の注記。実機では控えは中位 221.5ms 遅れる）。
	time.Sleep(20 * time.Millisecond)
	recordFileOp(fileOpDelete, nt, 7777, false)
	if !settleOpOverflowSample(fileOpDelete, key, since, deadline) {
		t.Fatal("**通知の後に届いた控えを数えていません。**" +
			"これが分子なので、計器は常に 0 を返すだけになります")
	}
	if n := fileOpOverflowRecorded.Load() - rec0; n != 1 {
		t.Errorf("op_overflow_recorded が %d 増えました（1 を期待）", n)
	}

	// (3) ★★**期限を越えて届いた控えは数えない。** 判定が遅れて走っても、
	// 見るのは**控えの時刻**であって走った時刻ではない。これが無いと、
	// 遅れて発火した分だけ窓が伸び、行列の長さの話が窓の長さの話に
	// 入れ替わる（#2073 のレビュー）。
	if settleOpOverflowSample(fileOpDelete, key, since, since.Add(time.Millisecond)) {
		t.Errorf("**期限（通知 +1ms）を越えて届いた控えを分子に数えました。**"+
			"控えは +%v に届いています。判定の遅れがそのまま窓の延長になり、"+
			"『待ち行列の期限の内側』という申し立てが崩れます",
			time.Since(since))
	}

	// 控えは**引き当てていない**（見るだけ）。棚に残っていること。
	if _, pid, ok := takeFileOpNow(fileOpDelete, p); !ok || pid != 7777 {
		t.Errorf("**計器が控えを棚から取り除いています**（ok=%v pid=%d）。"+
			"挙動を変えない約束が崩れており、後続の操作から主体を奪います", ok, pid)
	}
}

// ★**通知より「前」に棚にあった控えは数えないこと。**
//
// 測りたいのは「**通知のあとに**届いたか」である。前からあった控えは
// `takeFileOpNow` が通知の瞬間に引いているはずで（＝溢れの枝に来ない）、
// ここで数えると「待てば取れた」の根拠にならない量が分子に混ざる。
func TestARecordOlderThanTheNotificationIsNotCountedAsAttributable(t *testing.T) {
	setupFileOps(t)
	const p = `C:\Users\test\ovf-stale.txt`
	key := lookupKeyFor(p)

	// 通知より前の時刻で棚に置く。
	fileOpMu.Lock()
	fileOps[fileOpKey{kind: fileOpDelete, path: key}] =
		fileActorEntry{pid: 9999, at: time.Now().Add(-time.Second)}
	fileOpMu.Unlock()

	rec0 := fileOpOverflowRecorded.Load()
	since := time.Now()
	if settleOpOverflowSample(fileOpDelete, key, since, since.Add(fileOpRetryWindow)) {
		t.Error("**通知より前の控えを『待てていれば当たっていた』と数えました。**" +
			"起点の違う量が分子に入っています")
	}
	if n := fileOpOverflowRecorded.Load() - rec0; n != 0 {
		t.Errorf("op_overflow_recorded が %d 増えました（0 を期待）", n)
	}
}

// ★**判定が張られるのは `fileOpRetryWindow` の後であること。**
//
// 上の検査は判定の中身を時計から切り離して見る。残るのは「**待ち行列に
// 入れられていたら引き直されていた長さ**で判定している」という主張で、
// それはこの窓（`offerOp` が期限に使う値）でなければ意味が変わる。
func TestTheOverflowSampleIsCheckedAfterTheDeferredRetryWindow(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	resetOpOverflowSampler(t)

	// ★**検査用の 150ms では足りない。** `noteFileOpMiss` の記録が約 330ms
	// かかるので、控えを置く前に期限が来てしまう（機械の速さが答えに入る）。
	saved := fileOpRetryWindow
	fileOpRetryWindow = 2 * time.Second
	t.Cleanup(func() { fileOpRetryWindow = saved })

	const p = `C:\Users\test\ovf-wired.txt`
	nt := ntFor(t, p)
	d := fullDeferrer(t)

	rec0 := fileOpOverflowRecorded.Load()
	start := time.Now()
	evt := collector.FileEvent{Path: p, Action: "delete"}
	attributeFileOp(d, &evt, fileOpDelete, p, start)
	// ★ 時計の刻みを 1 つ跨いでから控える（上の検査と同じ理由）。
	time.Sleep(20 * time.Millisecond)
	recordFileOp(fileOpDelete, nt, 5555, false)
	if elapsed := time.Since(start); elapsed >= fileOpRetryWindow {
		t.Fatalf("控えを置くまでに %v かかり、期限 %v を越えました。"+
			"**この機械ではこの形で測れません**（窓を延ばすこと）", elapsed, fileOpRetryWindow)
	}

	// 検査が `settleOpOverflowSample` を呼ばなくても、タイマーが判定すること。
	waitUntil(t, "張られたタイマーが『待てていれば当たっていた』と数えるの", func() bool {
		return fileOpOverflowRecorded.Load()-rec0 == 1
	})
	t.Logf("タイマーは窓 %v の後に判定した（経過 %v）", fileOpRetryWindow, time.Since(start))
}

// ★★**期限は通知からの絶対時刻であること（標本を取った時点からではない）。**
//
// 待ち行列の期限は受け付けた時点の絶対時刻（`deferredFileEvent.deadline`）
// なので、起点が違うと「待ち行列に入れられていたら」を測らない。通知の瞬間に
// `takeFileOpNow` が錠を待ち、`offerOp` を試し、そのあとここへ来るので、
// バーストではその経過が無視できない（#2073 のレビュー）。
//
// ★**時計を進める手が無いので、通知を「窓の残り 100ms」の時点に置いて測る。**
// 絶対なら 100ms ほどで判定が走り、ここからの相対なら窓いっぱい（2 秒）かかる。
func TestTheOverflowSampleDeadlineIsAbsoluteNotRelativeToTheSampleCall(t *testing.T) {
	setupFileOps(t)
	resetOpOverflowSampler(t)

	saved := fileOpRetryWindow
	fileOpRetryWindow = 2 * time.Second
	t.Cleanup(func() { fileOpRetryWindow = saved })

	const p = `C:\Users\test\ovf-absolute.txt`
	nt := ntFor(t, p)
	key := lookupKeyFor(p)

	const remaining = 100 * time.Millisecond
	since := time.Now().Add(-fileOpRetryWindow + remaining)
	rec0 := fileOpOverflowRecorded.Load()
	start := time.Now()
	noteFileOpOverflow(fileOpDelete, key, since)
	// 控えは `since` より後・期限の内側（遅れ ≒ 窓 − 100ms）。
	recordFileOp(fileOpDelete, nt, 6666, false)

	waitUntil(t, "期限（通知 ＋ 窓）で判定が走るの", func() bool {
		return fileOpOverflowRecorded.Load()-rec0 == 1
	})
	if elapsed := time.Since(start); elapsed > fileOpRetryWindow/2 {
		t.Errorf("判定まで %v かかりました（残り %v のはず）。**期限を標本の時点から"+
			"数えています** —— 待ち行列の期限は受け付けた時点の絶対時刻なので、"+
			"起点が違うと測っているものが変わります", elapsed, remaining)
	}
}

// ★**控えが来なければ分子は増えない（分母だけ増える）。**
//
// これが無いと「溢れた分は全部当たっていた」と言う計器になり、
// 上限を上げる根拠として無意味になる。
func TestAnOverflowedFileOpWithNoRecordOnlyGrowsTheDenominator(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	resetOpOverflowSampler(t)

	const p = `C:\Users\test\ovf-never.txt`
	ntFor(t, p)
	d := fullDeferrer(t)

	sampled0, rec0 := fileOpOverflowSampled.Load(), fileOpOverflowRecorded.Load()
	evt := collector.FileEvent{Path: p, Action: "delete"}
	attributeFileOp(d, &evt, fileOpDelete, p, time.Now())
	if n := fileOpOverflowSampled.Load() - sampled0; n != 1 {
		t.Fatalf("op_overflow_sampled が %d 増えました（1 を期待）", n)
	}

	// 期限（150ms）を十分に越えて待つ。控えは一度も置かない。
	time.Sleep(3 * fileOpRetryWindow)
	if n := fileOpOverflowRecorded.Load() - rec0; n != 0 {
		t.Errorf("**控えが来ていないのに op_overflow_recorded が %d 増えました**（0 を期待）。"+
			"分子が分母と同じになると、この計器は『溢れた分は全部当たっていた』と"+
			"言うだけの飾りになります", n)
	}
}

// ★★**溢れていない経路では 1 つも増えないこと。**
//
// 通知の瞬間に当たった分と、待ち行列に入った分の両方を見る。どちらかが
// 混ざると母集団が「溢れた分」でなくなり、**13-4 で否定したのと同じ
// 母集団違いを自分で作る**。
func TestTheOverflowInstrumentIgnoresEveryPathThatDidNotOverflow(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	resetOpOverflowSampler(t)

	// (1) 通知の瞬間に当たった削除。
	const hit = `C:\Users\test\ovf-immediate.txt`
	recordFileOp(fileOpDelete, ntFor(t, hit), 1111, false)
	d := newFileActorDeferrer() // 空＝溢れない
	total0, sampled0, rec0 := overflowCounts()
	evt := collector.FileEvent{Path: hit, Action: "delete"}
	if deferred := attributeFileOp(d, &evt, fileOpDelete, hit, time.Now()); deferred {
		t.Fatal("即時に当たるはずの削除が待ち行列へ行きました")
	}
	if evt.PID != 1111 {
		t.Fatalf("即時の引き当てが効いていません（pid=%d）", evt.PID)
	}

	// (2) 空の待ち行列に入った削除。
	const defer1 = `C:\Users\test\ovf-deferred.txt`
	ntFor(t, defer1)
	evt2 := collector.FileEvent{Path: defer1, Action: "delete"}
	if deferred := attributeFileOp(d, &evt2, fileOpDelete, defer1, time.Now()); !deferred {
		t.Fatal("空の待ち行列に入りませんでした")
	}

	total, sampled, rec := overflowCounts()
	if total != total0 || sampled != sampled0 || rec != rec0 {
		t.Errorf("**溢れていない経路で計器が動きました**（op_overflow +%d / sampled +%d / "+
			"recorded +%d。いずれも 0 を期待）。母集団が『溢れた分』でなくなると、"+
			"13-4 で否定した母集団違いを自分で作ることになります",
			total-total0, sampled-sampled0, rec-rec0)
	}
}

// ★★**挙動が変わっていないこと。** 溢れた分は今と同じく
// **主体なしで即送信**され、`deferred_overflow` と外れの計数も変わらない。
//
// これが落ちたら、計器の追加だけの PR という前提が崩れている。
func TestAnOverflowedFileOpStillGoesOutImmediatelyWithoutASubject(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	resetOpOverflowSampler(t)

	const p = `C:\Users\test\ovf-behaviour.txt`
	nt := ntFor(t, p)
	// 棚には**別の鍵**で控えを置く（引き当てが起きないことを確かめるため）。
	recordFileOp(fileOpDelete, nt+`.other`, 2222, false)
	d := fullDeferrer(t)

	dovf0, missed0 := fileActorDeferredOverflow.Load(), fileOpMissed.Load()
	evt := collector.FileEvent{Path: p, Action: "delete"}
	deferred := attributeFileOp(d, &evt, fileOpDelete, p, time.Now())

	if deferred {
		t.Fatal("**溢れた削除を待ち行列に渡したと言っています。** 呼ぶ側が送らないので、" +
			"ファイル削除の記録そのものが消えます")
	}
	if evt.PID != 0 || evt.Username != "" {
		t.Errorf("溢れた削除に主体が付きました（pid=%d user=%q）。"+
			"**誤った主体は空欄より悪い**", evt.PID, evt.Username)
	}
	if n := fileActorDeferredOverflow.Load() - dovf0; n != 1 {
		t.Errorf("deferred_overflow が %d 増えました（1 を期待）。"+
			"**既存の計器の意味を変えないこと** —— 実績行は累計の差分で読まれています", n)
	}
	if n := fileOpMissed.Load() - missed0; n != 1 {
		t.Errorf("op_missed が %d 増えました（1 を期待）。溢れた分は外れとして"+
			"数える約束が変わっています", n)
	}
}

// ★★**標本の門がバーストを構造的に落とさないこと。**
//
// 溢れは**バーストのときしか起きない**ので、時間だけの門（「1 分に 1 件」）では
// **ほぼ何も取れない**。2026-10-15 に外れの標本でその失敗を踏んでいる
// （5 時間の標本 324 件が全部、毎分 1 件の定常の削除に当たった）。
//
// ★**時計は合成**で与える。機械の速さが答えに入らないので、遅い機械でも
// 同じ判定になる。
func TestTheOverflowSampleGateDoesNotStarveABurst(t *testing.T) {
	resetOpOverflowSampler(t)

	// 実測のピーク（13-3 / 9-3）に近い 2,000 件/秒 を 1 秒ぶん流す。
	const rate = 2000
	base := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	sampled := 0
	for i := 0; i < rate; i++ {
		now := base.Add(time.Duration(i) * time.Second / rate)
		if shouldSampleOpOverflowAt(now, fileOpOverflow.Add(1)) {
			sampled++
		}
	}

	// 床（125ms）が決める上限 ＝ 毎秒 8 件（＋1 件目）。**費用の上限**で、
	// 期限 2.5 秒のあいだ生きているタイマーは 20 本以下になる。
	const want = int(time.Second / fileOpOverflowSampleFloor) // 8
	if sampled < want {
		t.Errorf("1 秒に %d 件溢れて標本は %d 件でした（%d 件以上を期待）。"+
			"**時間だけの門にするとバーストを構造的に落とす** —— 2026-10-15 に"+
			"外れの標本で踏んだ失敗と同じ形です", rate, sampled, want)
	}
	if sampled > want+1 {
		t.Errorf("1 秒に %d 件溢れて標本が %d 件出ました（%d 件までを期待）。"+
			"**1 件ごとにタイマーを張ると数千個になる**（1 区間に 3,231 件）",
			rate, sampled, want+1)
	}
	// 秒の中で散っていること（各秒の先頭に固まっていない）。16 件ごとの門が
	// 無いと、床だけでは最初の 8 件＝最初の 4ms に固まる。
	t.Logf("1 秒 %d 件の溢れから標本 %d 件（床 %v・件数の門 %d 件ごと）",
		rate, sampled, fileOpOverflowSampleFloor, fileOpOverflowSampleEveryN)
}

// ★**定常（溢れが少ない）でも沈黙しないこと。** 1 件目は必ず出す。
func TestTheFirstOverflowIsAlwaysSampled(t *testing.T) {
	resetOpOverflowSampler(t)
	if !shouldSampleOpOverflowAt(time.Now(), fileOpOverflow.Add(1)) {
		t.Error("**最初の溢れが標本になりません。** 小さなバーストが 1 件も" +
			"標本に入らず、母集団だけが増えます")
	}
}

// ★**溢れの枝が、実際の通知のループと同じ判断であること。**
//
// `attributeFileOp` は `file_collector.go` から切り出したもので、検査は
// そちらを通らない。**切り出しで判断が変わっていない**ことを、3 つの枝が
// 期待どおり分かれるかで見る（上の検査が枝ごとの中身を見る）。
func TestAttributeFileOpTakesTheSameThreeBranchesAsTheNotifyLoop(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	resetOpOverflowSampler(t)

	// 待ち行列が無い構成（deferrer == nil）でも落ちず、溢れとしても数えない。
	const p = `C:\Users\test\ovf-nodeferrer.txt`
	ntFor(t, p)
	total0, dovf0, missed0 := fileOpOverflow.Load(), fileActorDeferredOverflow.Load(), fileOpMissed.Load()
	evt := collector.FileEvent{Path: p, Action: "delete"}
	if deferred := attributeFileOp(nil, &evt, fileOpDelete, p, time.Now()); deferred {
		t.Fatal("待ち行列が無いのに「渡した」と言っています")
	}
	if n := fileOpOverflow.Load() - total0; n != 0 {
		t.Errorf("待ち行列が無い構成を溢れとして %d 件数えました（0 を期待）。"+
			"**溢れていないものが母集団に入ると率が薄まります**", n)
	}
	if n := fileActorDeferredOverflow.Load() - dovf0; n != 0 {
		t.Errorf("待ち行列が無い構成で deferred_overflow が %d 増えました（0 を期待）", n)
	}
	if n := fileOpMissed.Load() - missed0; n != 1 {
		t.Errorf("op_missed が %d 増えました（1 を期待）", n)
	}

	// 名前変更も同じ経路を通ること（種類が混ざらない）。
	const r = `C:\Users\test\ovf-rename.txt`
	recordFileOp(fileOpRename, ntFor(t, r), 3333, false)
	d := newFileActorDeferrer()
	evtR := collector.FileEvent{Path: r, Action: "rename"}
	if deferred := attributeFileOp(d, &evtR, fileOpRename, r, time.Now()); deferred {
		t.Fatal("即時に当たるはずの名前変更が待ち行列へ行きました")
	}
	if evtR.PID != 3333 {
		t.Fatalf("名前変更の引き当てが効いていません（pid=%d）", evtR.PID)
	}
}

// 送信が止まらないこと（待ち行列のワーカーが回っている普通の構成で、
// 溢れた分がその場で送られる）。上の検査は `attributeFileOp` の戻り値を
// 見るだけなので、呼ぶ側まで含めた形をここで 1 度だけ見る。
func TestAnOverflowedFileOpIsEmittedByTheCaller(t *testing.T) {
	setupFileOps(t)
	resetOpMissSampler(t)
	resetOpOverflowSampler(t)

	d := fullDeferrer(t)
	var got emitted

	const p = `C:\Users\test\ovf-emitted.txt`
	ntFor(t, p)
	evt := collector.FileEvent{Path: p, Action: "delete"}
	if deferred := attributeFileOp(d, &evt, fileOpDelete, p, time.Now()); !deferred {
		// 呼ぶ側（file_collector.go）はここで送る。
		got.emit(evt)
	}
	evts := got.wait(t, 1, time.Second)
	if evts[0].Path != p {
		t.Fatalf("送られたのは %q でした（%q を期待）", evts[0].Path, p)
	}
}
