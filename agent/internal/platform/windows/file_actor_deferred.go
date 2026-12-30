//go:build windows

package windows

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// 実行主体を引けなかった create を、ETW の控えが届くまで待たせてから送る。
//
// ★★**ReadDirectoryChangesW の通知は、ETW の CREATE より先に届く。**
// 実測 (2026-09-25, WIN-ENDPOINT-01, 1.4.18): 引き当てを外した標本 244 件の
// **全部**で、控えはあとから棚に入っていた。遅れは中央値 619ms・最大 2,859ms。
// 引き当ては通知を受けた瞬間に 1 回だけ行い、外れたら諦めていたので、
// 利用者名はほとんど付かなかった（1 プロセスで matched 100 / missed 1,295）。
//
// ここで確かめてから直している。**否定済みの仮説**:
//   - 鍵の形の不一致        … 同じボリューム・表記・小文字化（1.4.17 の標本）
//   - DOS→NT 変換の失敗     … nt_converted=false は 76 件中 0 件
//   - ETW がその作成を見ない … recorded_later=false は 244 件中 0 件
//
// ── 設計 ─────────────────────────────────────────────────────────────
//
// **通知のループは止めない。** そこで待つとファイル監視全体が遅れる。
// 外れた create だけをここへ渡し、1 本のワーカーが先頭から順に、控えが届くか
// 期限が来るまで引き直す。受付順＝期限順なので、先頭を待っている間に後ろの
// 期限が先に来ることはない。
//
// **溢れたら待たずに送る。** 待ち行列が満杯なのはバーストのときで、それは
// ランサムウェア検知が最も必要とするときでもある。止めて遅らせるより、
// 実行主体の無いイベントを遅れずに流す方を選ぶ（外れとして数える）。
//
// **止めるときは残りを全部送る。** 待ち行列の中身は、まだどこにも送られていない
// 本物のイベントである。捨てれば作成の記録そのものが消える。
//
// イベントの Timestamp は通知を受けた時刻のまま変えない。送る順番は前後するが、
// 時刻で窓を切る検知には影響しない。

// fileActorRetryWindow は、外れた create を待つ最長時間。
//
// 実測の最大遅れ 2,859ms を覆い、かつ控えの期限（fileActorTTL = 5 秒）の
// 内側に収める。**待ちの上限がそのまま送信の遅れの上限になる**ので、
// 長くしすぎない。検査で縮められるよう変数にしてある。
var fileActorRetryWindow = 3 * time.Second

// fileActorRetryPoll は引き直しの間隔。
var fileActorRetryPoll = 100 * time.Millisecond

// fileActorDeferredCap は待ち行列の長さ。
//
// 定常の外れは 1 分に数件（実測）。バーストで溢れた分は待たずに送るので、
// ここは「定常を余裕で収める」大きさでよい。
//
// ★★**バーストでは実際に溢れる**（2026-11-03 / 11-05、
// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の 11-2 と 13-3）。
// 誘発したバーストで `deferred_overflow` は 1 区間に **+2,449 / +4,678**、
// 別の日の 2 回では **+3,231 / +2,917** 増えた。同じ区間の `op_evicted` は
// **0** —— `fileOpMax` を 8192 にした後は、**溢れているのは棚ではなくここ**である。
//
// ★★**上げるかどうかは未決。かつてここに「上げても得られるのはほぼ 0 ポイント」と
// 書いてあったが、それは誤りだった（13-4 で否定された）。**
//
//   - 根拠にしていたのは `recorded_later` の **0 / 24**・**0.10〜0.12%**（11-1 / 9-5）
//     だが、あれは**外れとして確定したものを 3 秒後に見た標本**で、**母集団が違う**。
//     待ち行列が買っている分の上限にはならない
//   - 実測（13-2 / 13-3）では、**付与された ops のほぼ全部がこの待ち行列の中で
//     当たっている**（定常 253/253、バースト 68/68。通知の瞬間の `takeFileOpNow`
//     で当たったものは 0 件）。**ここを溢れさせた分は、待てていれば当たっていた
//     可能性がある**
//
// ★**それでも、数字を出す前に値を変えないこと。** 要るのは「**溢れた分の
// 付与率**」を直接出す計器で、いまそれは無い（溢れた分は `deferred_overflow` に
// 数えられて即送信され、後から追えない）。`fileOpMax` を 1024 → 8192 にしたときは
// 押し出しが消えても付与率は動かなかった（10-5）——**同じ形の変更を、同じ根拠の
// 薄さで二度やらない。**
//
// ★ ops を待たせること自体をやめる案は**否決**（13-5 の 1）。やめると
// `op_matched` がほぼ 0 になる。
//
// ★★**その計器が入り、実機で読んだ。前提が変わっていた**（2026-11-23、
// doc 32 節。計器は #2073）。**上の数字が誤りだったのではない** —— 同じ処方・
// 同じレートのバースト（5,089 / 5,430 件/秒 対 13-3 の 5,213 / 5,324）なのに、
// **この待ち行列は溢れなかった**:
//
//	op_overflow        +0 / +0   ← ops 側の溢れ（#2073 で新設。これが母集団）
//	deferred_overflow  +0 / +228 ← 13-3 の +3,231 / +2,917 は**再現しない**
//	op_recorded        +54,308   ← 13-3 では +121
//
// ★**だから「溢れた分の付与率」は分母 0 で、定義できない。** **上げる根拠も、
// 上げない根拠も、いま無い。** ★★「上げても無駄」は**測っていない**ので
// 書かないこと（この注記が一度その形で誤っている）。
//
// ★**`deferred_overflow` +228 を分母にしないこと。** あれは作成と ops の
// **合計**で、同じ区間の `op_overflow` は +0 —— **228 件は全部作成側**である。
// ops だけを別に数えた理由がそのまま実機で出た（32-2）。
//
// **13-3 で溢れたのは、ETW が控えを運んでいなかったから**である。ワーカーが
// 1 件ずつ期限まで握るので行列が詰まった。いまは控えが届くので `settle` の
// 最初の 1 回で当たって即座に流れる（32-2-1）。
//
// **損失は棚（`fileOpMax`）の押し出しへ移った**（`op_evicted` +20,290 /
// +24,986）。**それでも付与率は 92.9 / 98.1%** なので、そちらも「足りない」の
// 根拠にはならない（32-4。混ぜないこと）。
//
// ★**計器は残っているので、`op_overflow` が非 0 になった区間が現れたときに
// 初めて率が読める —— そのときに読む。** 合成で溢れを起こすことはできるが、
// それで出る母集団は「原理的に引けない族」に偏る（32-3）。
const fileActorDeferredCap = 1024

var (
	// 待ってから当たった件数（matched の内数）。**この修正が効いているかは、
	// これが伸びるかで測る。**
	//
	// ★**これは作成（`item.op == 0`）だけを数える。** ops（削除・名前変更）は
	// 下の `fileOpMatchedLate` で別に数える。互換のため**ここの意味は変えない**
	// —— 実績行の `matched_late` は作成側の数字として読まれている。
	fileActorMatchedLate atomic.Uint64
	// ops（削除・名前変更）で、待ってから当たった件数（op_matched の内数）。
	//
	// ★**長らく存在しなかった。** `settle` の当たった枝が
	// `pid != 0 && item.op == 0` で囲まれていたため、ops には
	// 「待ってから当たった」件数が無く、**`op_matched` の内訳（通知の瞬間に
	// 当たった分 / 待ち行列で待ってから当たった分）を実績行から引き算で
	// 出せなかった**。`op_expired` が無かったときと同じ形の穴（#1462）。
	//
	// 読み方は
	// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の
	// 8-1、この穴を名指しした 11-2-1、そして**実機で読んだ 13 節**。
	//
	// ★★**`op_matched` と同じ値で張り付くのが正常である**（2026-11-05 実測、13-2 /
	// 13-3）。定常 8 区間で **253/253**、バースト 2 回で **68/68** —— **通知の瞬間の
	// `takeFileOpNow` で当たったものは 0 件**だった。**同じ値だから壊れている、
	// と読まないこと。**
	//
	// ★**ここに「伸びないはず（ほぼ 0 のはず）。0 近傍なら ops を待たせる意味が
	// 無いという答えだ」と書いてあったが、誤りだった。** 根拠にしていた
	// `recorded_later` の 0.1%（11-1 / 9-5）は**外れとして確定したものを 3 秒後に
	// 見た標本**で、母集団が違う（13-4）。**待ちは付与のほぼ全部を買っている。**
	//
	// `op_matched` との差が「通知の瞬間に当たった分」だが、**その欄は無い**ので
	// 差として読むしかない。**待ち時間そのものにも計器が無い** —— 言えるのは
	// 「待ち行列の中で当たった」までで、1 秒待ったとは限らない（13-4）。
	//
	// ★★**「`op_matched` と同じ値で張り付く」は、13 節の母集団での姿である**
	// （2026-11-23、doc 32-2 で前提が変わった）。**253/253・68/68 が測り間違い
	// だったのではない** —— 同じ処方のバーストを `1.4.52-rc.ovf` で起こすと、
	// 控えが届くようになったので**即時に当たる分が現れた**:
	//
	//	op_matched 4,610 / op_matched_late 4,583（差 27）
	//	op_matched 5,976 / op_matched_late 5,739（差 237）
	//
	//   - ★**だから「同じ値でないから壊れている」とも読まないこと。** 上の
	//     「同じ値だから壊れている、と読まない」と**両方が必要**である。
	//     この欄について言えるのは **`op_matched` の内数であること**だけで、
	//     差がどれだけになるかは母集団（ETW の控えの到達）で決まる
	//   - **待ちが付与の大半を買っていることは変わらない**（差は 27 / 237 件で、
	//     残りはこの待ち行列の中で当たっている）。変わったのは「ほぼ全部」が
	//     「大半」になったことだけである。★**この 2 つの数から率を作って
	//     引用しないこと** —— doc に在るのは上の 4 つの数と付与率
	//     92.9 / 98.1% で、それは別の比（当たり / 当たり＋外れ）である
	fileOpMatchedLate atomic.Uint64
	// 待ち行列が溢れ、待たずに送った件数。
	fileActorDeferredOverflow atomic.Uint64
	// 待ち行列の中で止められ、待ち切らずに送った件数（停止時）。
	fileActorDeferredFlushed atomic.Uint64
)

type deferredFileEvent struct {
	evt      collector.FileEvent
	deadline time.Time
	// op は引く棚の種類。0 は作成（fileActors）、それ以外は削除・名前変更
	// （fileOps）。**作成の控えで削除を説明しない**ため、種類ごとに引く。
	op fileOpKind
}

type fileActorDeferrer struct {
	q chan deferredFileEvent
}

func newFileActorDeferrer() *fileActorDeferrer {
	return &fileActorDeferrer{q: make(chan deferredFileEvent, fileActorDeferredCap)}
}

// offer は evt を待ち行列に入れる。**決して待たない。** 満杯なら false。
func (d *fileActorDeferrer) offer(evt collector.FileEvent, now time.Time) bool {
	select {
	case d.q <- deferredFileEvent{evt: evt, deadline: now.Add(fileActorRetryWindow)}:
		return true
	default:
		return false
	}
}

// offerOp は削除・名前変更のイベントを待ち行列に入れる。**決して待たない。**
//
// 期限は作成より短い（fileOpRetryWindow）。
//
// ★★**「削除では ETW の方が先に来るので、ここで待つのはほぼ『原理的に引けない
// もの』である」と書いてあったが、実測は逆だった**（2026-11-05、
// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の 13-4）。
// 先に来るのは **RDCW の通知**で、ETW の控えは**中位 221.5ms・最大 1,420ms
// 遅れて**届く。だから:
//
//   - **ここで待つことが、付与のほぼ全部を買っている。** 付与された ops は
//     定常 253/253・バースト 68/68 が**この待ち行列の中の引き直しで**当たって
//     いて、通知の瞬間の `takeFileOpNow` で当たったものは **0 件**（13-2 / 13-3）
//   - つまり**この待ちを外すと `op_matched` はほぼ 0 になる**（13-5 の 1 で否決）
//
// 「原理的に引けないもの」（別ルートへの移動元の削除・変更前の名前）も確かに
// ここへ来るが、**それは外れとして確定した側の話**で、当たっている側の説明では
// ない（11-1 の `recorded_later` 0.1% は、その確定した外れを 3 秒後に見た標本。
// 母集団が違う）。
//
// ★★**結論は変わらないが、理由が変わった**（2026-11-23、doc 32-2-1）。
// 上の 2 行は**その版では正しい**。いまは**控えが届くので、`settle` の最初の
// 1 回で当たって即座に流れる** —— 待ちが買っているのは「100ms ごとに引き直す
// あいだに控えが届くこと」ではなく、**通知の時点で棚を見るだけでは早すぎる**
// ことである（ETW の控えは中位 221.5ms 遅れる。13-4）。だから:
//
//   - **待ちを外せば `op_matched` が落ちるのは変わらない**（通知の瞬間に
//     当たるのは 4,610 件中 27 件・5,976 件中 237 件。32-2）
//   - ★**「ここで 2.5 秒いっぱい待っている」とは限らない**のも変わらない。
//     13-3 の母集団では 1 件ずつ期限まで握って行列が詰まったが、**いまは
//     詰まらない**（`op_overflow` +0。`fileActorDeferredCap` の注記）
//
// ★受付順＝期限順の約束は、期限の長さが種類で違うと崩れる。先頭が作成（3 秒）、
// 次が削除（1 秒）だと、削除は先頭を待つ間に自分の期限を過ぎる。**それでも
// 取りこぼさない** —— settle は期限を過ぎていても最初に 1 回は引くので、
// 控えが既にあれば当たる。遅れるのは送信だけで、上限は作成の期限と同じ。
func (d *fileActorDeferrer) offerOp(evt collector.FileEvent, op fileOpKind, now time.Time) bool {
	select {
	case d.q <- deferredFileEvent{evt: evt, deadline: now.Add(fileOpRetryWindow), op: op}:
		return true
	default:
		return false
	}
}

// run は待ち行列を先頭から処理する。emit はイベントを 1 件送る。
func (d *fileActorDeferrer) run(ctx context.Context, emit func(collector.FileEvent)) {
	for {
		select {
		case <-ctx.Done():
			d.flush(emit)
			return
		case item := <-d.q:
			if !d.settle(ctx, item, emit) {
				d.flush(emit)
				return
			}
		}
	}
}

// settle は 1 件を、控えが届くか期限が来るまで引き直してから送る。
// 止められたら（ctx 終了）その 1 件を送って false を返す。
func (d *fileActorDeferrer) settle(ctx context.Context, item deferredFileEvent, emit func(collector.FileEvent)) bool {
	for {
		if name, pid, ok := d.lookup(item); ok {
			item.evt.Username, item.evt.PID = name, pid
			// 待ってから当たった分を、作成と ops で**別に**数える。
			// どちらも matched の内数で、挙動には影響しない。
			if pid != 0 {
				if item.op == 0 {
					fileActorMatchedLate.Add(1)
				} else {
					fileOpMatchedLate.Add(1)
				}
			}
			emit(item.evt)
			return true
		}
		now := time.Now()
		if !now.Before(item.deadline) {
			// 待ち切っても来なかった。**ここで初めて外れとして数える**
			// （引き直しの回数ぶん数えない）。標本もここで出る（作成・op とも）。
			if item.op == 0 {
				noteFileActorMiss(lookupKeyFor(item.evt.Path), item.evt.Path)
			} else {
				noteFileOpMiss(item.op, lookupKeyFor(item.evt.Path), item.evt.Path)
			}
			emit(item.evt)
			return true
		}
		wait := fileActorRetryPoll
		if rem := item.deadline.Sub(now); rem < wait {
			wait = rem
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			fileActorMissed.Add(1)
			fileActorDeferredFlushed.Add(1)
			emit(item.evt)
			return false
		case <-t.C:
		}
	}
}

// lookup は item の種類に応じた棚を 1 回引く。
func (d *fileActorDeferrer) lookup(item deferredFileEvent) (string, uint32, bool) {
	if item.op == 0 {
		return takeFileActorNow(item.evt.Path)
	}
	return takeFileOpNow(item.op, item.evt.Path)
}

// flush は待ち行列に残っているものを、待たずに全部送る。
func (d *fileActorDeferrer) flush(emit func(collector.FileEvent)) {
	n := 0
	for {
		select {
		case item := <-d.q:
			fileActorMissed.Add(1)
			fileActorDeferredFlushed.Add(1)
			emit(item.evt)
			n++
		default:
			if n > 0 {
				slog.Info("停止のため、実行主体を待っていたファイル作成を待たずに送りました",
					"count", n)
			}
			return
		}
	}
}
