//go:build windows

package windows

import (
	"sync"
	"sync/atomic"
	"time"
)

// ─── 待ち行列が溢れた分の「待てていれば当たっていたか」（13-5 の 3） ────────
//
// ★★**これは `fileActorDeferredCap` を上げるかどうかを決めるための計器である。**
// 値は変えていない。
//
// 答えたい問いは 1 つ:
//
//	待ち行列が溢れて即送信された分（`deferred_overflow`）のうち、
//	**待てていれば当たっていた**のはどれだけか
//
// これが大きければ上限を上げる価値があり、ほぼ 0 なら上げても意味が無い。
// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の 13-5 の 3。
//
// ── なぜ既にある標本では答えられないのか ─────────────────────────────
//
// ★★**`recorded_later`（`noteFileOpMiss` の近い照会）を流用してはいけない。**
// あれは**外れとして確定したもの**を 3 秒後に見た標本で、**母集団が違う**
// （13-4）。その 0.1% を「待ち行列が買える上限」として読んだのが #1731 で
// 否定された誤りの構造そのものである（台帳と
// `fileActorDeferredCap` の注記）。**溢れた分だけを母集団にする。**
//
// ── 測り方 ───────────────────────────────────────────────────────────
//
// 溢れた項目は、待ち行列に入れられていれば `offerOp` の時点 ＋
// `fileOpRetryWindow` まで引き直されていた。だから**通知の時点から同じ長さ
// 待って棚を見る**。`recordedAfterOp` と同じで、**引き当てない** ——
// 見るだけなので挙動は変わらない（溢れた分は今と同じく主体なしで即送信）。
//
// ★★**期限は絶対時刻**（`now.Add(fileOpRetryWindow)`。`offerOp` と同じ式）で、
// **分子に入れるのは控えの時刻がその期限の内側にあるものだけ**である。
// 「窓のあいだ待って、走った時点で棚にあれば数える」だと、タイマーの発火の
// 遅れがそのまま窓の延長になり、**宣言した窓の外の控えが分子に入る**
// （#2073 のレビュー）。そうなると行列の長さ（`fileActorDeferredCap`）の話が
// 窓の長さ（`fileOpRetryWindow`）の話に入れ替わり、下限だという下の申し立ても
// 崩れる。
//
// ★★**出る数は下限である。** 期限に 1 度しか見ないので、次の 2 つは
// 分子に入らない:
//
//   - 期限より前に届いた控えが、**同じパスへの次の操作**に引かれて棚から
//     消えた分（`takeFileOpNow` は引き当てた控えを取り除く）
//   - 満杯の押し出し・TTL の掃除で消えた分（`op_evicted` / `fileOpTTLSwept`）
//
// 待ち行列のワーカーは 100ms ごとに引き直すので、**本物の待ちはこれより
// 強い**。だから:
//
//	分子が大きい   → 上限を上げる価値がある（下限なので、本当はもっと大きい）
//	分子がほぼ 0   → **「上げても意味が無い」の証明にはならない。**
//	                 `op_evicted` が 0 であることを併せて確かめること
//
// 一気消し（`rmdir /s /q`）のように**パスが 1 回ずつしか現れない**バーストでは
// 1 つめの経路は起きず、2 つめは `op_evicted` で見える。13-3 のバーストは
// `op_evicted` が 0 だったので、その条件では下限はほぼ真値である。
//
// ★★**その「ほぼ真値」の条件は、もう成り立たない**（2026-11-23、doc 32-2）。
// **13-3 の観測が誤りだったのではない** —— 同じ処方のバーストを
// `1.4.52-rc.ovf` で起こすと `op_evicted` が **+20,290 / +24,986** 出た。
// 2 つめの経路が開いているので、**この条件下の分子は真値よりかなり下**に出る。
// **`op_evicted` を併記しないと率が読めない**（上の表のとおり）。
//
// ★なお**この実機の窓では率そのものが出なかった** —— 待ち行列が溢れず
// （`op_overflow` +0）、**分母が 0** だったからである（32-0 の 2）。計器が
// 実機の溢れを数えることは別の形で確かめたが、その母集団は「原理的に引けない
// 族」に偏るので率には使えない（32-3）。
//
// ★**3 つめ、小さいもの。** `recordedAfterOp` は控えの時刻が通知より
// **後**（`After`）であることを求めるので、Windows の粗い時計
// （約 15.6ms）で**同じ刻みに入った控えは数えない**。実機で ETW の控えは
// 中位 221.5ms 遅れて届く（13-4）ので実害は無いが、ここも下限の向きである。
// **この比較は既にある近い／遠い照会と共用なので変えない**（変えると
// 17〜23 節の数字と起点が揃わなくなる）。
const (
	// fileOpOverflowSampleEveryN は件数の門。**1 件目は必ず出す。**
	//
	// ★★**時間だけの門にしてはいけない。** 溢れは**バーストのときしか
	// 起きない**ので、「1 分に 1 件」のような門では**ほぼ何も取れない**。
	// 外れの標本で 2026-10-15 にその失敗を踏んでいる
	// （`shouldSampleOpMissAt` の上の注記。5 時間の標本 324 件が全部、
	// 毎分 1 件の定常の削除に当たり、バースト側は 1 件も入らなかった）。
	fileOpOverflowSampleEveryN = 16
	// fileOpOverflowSampleFloor は標本の間隔の床。**費用はここで決まる。**
	//
	// 溢れは 1 区間に 3,231 件出る（13-3）。1 件ごとに `time.AfterFunc` を
	// 張ると数千個のタイマーになるので、**毎秒 8 件**で頭を押さえる ——
	//
	// ★**この 3,231 件は費用の見積りとしてはそのまま使える**（2026-11-23 の
	// 実機では ops 側は溢れず、わざと起こした移動の形で `op_overflow` +998
	// だった ＝ doc 32-3。**見積りの側に余裕がある向き**）。ただし
	// **「毎区間これだけ溢れる」とは読まないこと** —— 実負荷で非 0 になる
	// 条件は分かっていない（32-6）。
	// 期限（2.5 秒）のあいだ生きているタイマーは **20 本以下**。閉包が
	// 抱えるのは鍵の文字列 1 本（`fileOpLateCheckFar` と同じ形）。
	//
	// ★**床と件数の門を組み合わせるのは、秒の中で標本を散らすため。**
	// 床だけなら各秒の先頭 8 件（＝バースト 2,186 件/秒 では最初の 4ms）に
	// 固まる。16 件ごと＋床 125ms なら、8 件が秒内に散る。
	//
	// ★**それでも無作為ではない。** 控えの遅れが秒内の位置で決まらないと
	// 見ているが、**確かめてはいない**。
	fileOpOverflowSampleFloor = 125 * time.Millisecond
)

var (
	// ops 側で待ち行列が溢れた件数（**間引く前**。これが母集団）。
	//
	// ★**`deferred_overflow` と同じではない。** あちらは作成と ops の
	// **合計**で、実績行では 1 つの数字になっている。率の母集団に
	// 使えないので、ops の分をここで別に数える（起点の違う量を混ぜない）。
	fileOpOverflow atomic.Uint64
	// そのうち標本にした件数（**率の分母**）。
	fileOpOverflowSampled atomic.Uint64
	// 標本のうち、待ち行列の期限までに控えが届いていた件数（**率の分子**）。
	// ＝「待てていれば当たっていた」分。上の注記のとおり**下限**。
	fileOpOverflowRecorded atomic.Uint64
)

// 最後に標本を出した時刻。**床の判定だけに使う。**
var (
	opOverflowSampleMu     sync.Mutex
	lastOpOverflowSampleAt time.Time
)

// shouldSampleOpOverflowAt は、now に溢れた（累計 total 件目の）項目を
// 標本にするかを返す。**1 件目は必ず出す。**
func shouldSampleOpOverflowAt(now time.Time, total uint64) bool {
	opOverflowSampleMu.Lock()
	defer opOverflowSampleMu.Unlock()

	if lastOpOverflowSampleAt.IsZero() {
		lastOpOverflowSampleAt = now
		return true
	}
	if total%fileOpOverflowSampleEveryN != 0 {
		return false
	}
	if now.Sub(lastOpOverflowSampleAt) < fileOpOverflowSampleFloor {
		return false
	}
	lastOpOverflowSampleAt = now
	return true
}

// noteFileOpOverflow は、待ち行列が溢れて即送信した削除・名前変更 1 件を数え、
// 間引いて「待ち行列に入れられていたら当たっていたか」を測る。
//
// **挙動は変えない。** 棚を見るだけで、引き当て直さない（`recordedAfterOp` は
// 控えを取り除かない）。呼ぶのは `attributeFileOp` の溢れの枝だけ。
func noteFileOpOverflow(op fileOpKind, key string, now time.Time) {
	total := fileOpOverflow.Add(1)
	if !shouldSampleOpOverflowAt(now, total) {
		return
	}
	fileOpOverflowSampled.Add(1)
	// ★★**期限は絶対時刻で持つ。** `offerOp` とまったく同じ式
	// （`now.Add(fileOpRetryWindow)`）で、そこまでの**残り**でタイマーを張る。
	//
	// `time.AfterFunc(fileOpRetryWindow, …)` だと、**ここへ来るまでの経過が
	// 窓に足される** —— 通知の瞬間に `takeFileOpNow` が錠を待ち、`offerOp` を
	// 試し、そのあとここに来るので、バーストでは無視できない。待ち行列の
	// 期限は受け付けた時点の絶対時刻（`deferredFileEvent.deadline`）なので、
	// **同じ起点にしないと「待ち行列に入れられていたら」を測らない**
	// （#2073 のレビューで指摘された）。
	deadline := now.Add(fileOpRetryWindow)
	time.AfterFunc(time.Until(deadline), func() {
		settleOpOverflowSample(op, key, now, deadline)
	})
}

// settleOpOverflowSample は標本 1 件を、待ち行列の期限（`deadline`）で判定する。
// true なら「待てていれば当たっていた」として分子を増やした。
//
// ★**関数にしてあるのは、判定を時計から切り離して検査できるようにするため。**
// 期限を跨ぐ形で検査すると、`noteFileOpMiss` の記録（実測で約 330ms）が
// 検査用の短い期限（150ms）を食い潰し、**機械の速さが答えに入る**。
// 「待てていれば当たっていた」の意味そのものはここで固定し、タイマーが
// `fileOpRetryWindow` で張られていることは別の検査が見る。
//
// ★★**期限を越えて届いた控えは数えない。** タイマーの発火は遅れる
// （バーストでは特に）ので、**走った時刻ではなく控えの時刻**を期限と
// 突き合わせる。これが無いと、遅れて発火した分だけ窓が伸び、**上限として
// 宣言した「待ち行列の期限の内側」を越えた控えが分子に入る** ——
// 行列の長さ（`fileActorDeferredCap`）の話が窓の長さ（`fileOpRetryWindow`）の
// 話に入れ替わり、下限だという申し立ても崩れる（#2073 のレビュー）。
func settleOpOverflowSample(op fileOpKind, key string, since, deadline time.Time) bool {
	later, lag := recordedAfterOp(op, key, since)
	if !later || lag > deadline.Sub(since) {
		return false
	}
	fileOpOverflowRecorded.Add(1)
	return true
}
