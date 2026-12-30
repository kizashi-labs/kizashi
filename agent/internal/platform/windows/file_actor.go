//go:build windows

package windows

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

// Windows の file イベントには**誰が触ったかが入っていなかった**（P4-14）。
// UEBA は file を利用者ごとに数えるので、名前が無い種別は検知側の入口で捨てられ、
// `file_op_count` はその端末で丸ごと数えられない。
//
// 収集は `ReadDirectoryChangesW` で、これは**仕組み上パスと操作しか報告しない**。
// PID も利用者も無い。台帳にも「現行コレクタが PID を持たない」と書いてあった。
//
// ★ ところが実行主体は**既に流れていて、捨てられていた**。
//
// `pipe_etw.go` は名前付きパイプの検知のために Microsoft-Windows-Kernel-File を
// 購読している。その CREATE キーワードは**ホスト上の全ファイル作成**を配送し、
// コールバックがパイプ以外を捨てていた。ETW のイベントは
// `System.Execution.ProcessID` を持ち、`usernameForPID` もある。
// **足りなかったのは、捨てる前に拾うことだけだった。**
//
// ここはその受け皿。ETW 側が作成を見たら PID を控え、
// `ReadDirectoryChangesW` 側が同じパスの作成を報告したときに引き当てる。

// fileActorTTL は控えた PID を引き当てられる時間。ETW の作成通知と
// ReadDirectoryChangesW の通知はほぼ同時に来るので短くてよい。**長くすると
// 別人の操作に古い作成者を貼り付ける**ので、短さは安全側である。
//
// ★`fileOpRetryWindow` / `fileActorRetryPoll` / `fileActorLateCheck` と同じく
// **検査から動かせるよう変数にしてある。** 棚の深さを測る検査
// （`TestAFileOpBurstAtTheMeasuredPeakKeepsItsAttribution`）は、流し終えるまでの
// 実時間がこの期限を超えると**正しい実装のまま落ちる** —— 落ちた理由が棚の
// 深さではなく期限切れになるからで、以前はそれを 5 秒の番人で検出していた
// （負荷の重い走行で実際に発火した。16.4 秒）。期限を外して測れば、実時間は
// 答えに入らない。**本番の値は変えていない。**
//
// ★★**この作法（検査から可変グローバルを書き換える）は、競合検査が無い
// ままに増えていた。** `agent-os-tests.yml` が `-race` を当て始めたのは
// 2026-11-11 で、それまでこのパッケージに競合検査は一度も当たっていない。
// 当ててみると**指摘は 0 件**だった（7 走行。検出器が武装していることは
// 意図的な競合を仕込んで確かめた）。残っている形はこうである:
//
//	書く側（検査）   錠を 1 つも取らない
//	読む側           **場所によって違う**
//
// この 4 か所がこの変数を読む:
//
//	file_actor.go     の掃除           fileActorMu の下
//	file_actor_ops.go の掃除           fileOpMu の下
//	resolveFileActor                   **錠の外**
//	takeFileOpNow の期限判定           **Unlock した後なので錠の外**
//
// ★**なので「書く側で対応する錠を取れば直る」は成り立たない。** 半分は
// 錠を取らずに読んでいるので、書く側だけ錠を取っても happens-before は
// できない。`fileOpRetryWindow` / `fileActorRetryPoll` /
// `fileActorRetryWindow` / `fileActorLateCheck` / `fileOpLateCheckFar` は
// **4 か所とも錠の外**で、こちらは錠では一切直らない。
//
// ★**0 件なのは偶然に近い。** 待ち行列のワーカー（`fileActorDeferrer.run`）は
// 検査が `defer cancel()` するだけで**待ち合わせていない**ので、次の検査が
// これらを書き換える時点でまだ走っていることがある。いま報告が出ないのは、
// ワーカーが読んだ後に `emitted` の mutex を通り、検査本体も同じ mutex を
// 通ることで前後関係が**たまたま**付いているからで、設計でそうしたのではない。
// 待ち合わせを入れれば根本から消えるが、送信先のチャネルに上限がある検査
// （`TestTheDeferredDeadlineIsAbsoluteSoABatchExpiresTogether` の 512）では
// 停止時の掃き出しで詰まって join が返らなくなる。**指摘が 0 件のうちは
// 作り替えない** —— 代わりに `-race` を当てて、潜在が顕在になった瞬間に
// 鳴るようにした。経緯と実測は
// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md` 26 節。
var fileActorTTL = 5 * time.Second

const (
	// fileActorMax は控えの上限。**実負荷では溢れる。それでも足りている。**
	//
	// ★「監視ルートの外を捨てるようになったので溢れることはまずない」と
	// 書いてあったが、**誤りだった**。検証端末 ENDPOINT-01 の 1 プロセスで
	// 押し出しが 113.9 万件に達している（2026-10-07）。
	//
	// 溢れる理由は上限の小ささではなく、**出入りが非対称**だから:
	// 棚は ETW Kernel-File の CREATE で埋まるが、CREATE は作成だけでなく
	// **オープンでも飛ぶ**（pipe_etw.go の volume note）。一方、引き当てに
	// 来るのは `ReadDirectoryChangesW` が報告する実際の作成だけ。
	// **棚はオープンで埋まり、作成でしか引かれない**（実測で 3 桁以上違う:
	// ENDPOINT-02 の作成は 0.084 件/秒、ホスト全体の CREATE は 376 件/秒）。
	//
	// 掃除（期限切れの削除）は満杯の枝でしか走らないので、満杯のときの棚の
	// 深さは Δ = fileActorMax / R 秒（R = 監視ルート内の ETW 記録レート）。
	// 押し出しが始まるのは Δ ≤ fileActorTTL、すなわち **R ≥ 4096/5 = 819 件/秒**。
	// このとき押し出される控えは**押し出される時点で期限切れ寸前**なので、
	// **押し出しの件数は喪失の件数ではない**。害が出るのは Δ が引き当ての
	// 待ち時間（引き直しの間隔 100ms ＋ 待ち行列の順番待ち）を下回るときだけ。
	//
	// 実測 (2026-10-13, 24 時間, 1.4.25) がそれを裏づけている:
	//
	//	ENDPOINT-01（押し出し 113.9 万件）  作成の付与率 98.3%
	//	ENDPOINT-02（押し出しなし）         作成の付与率 99.9%
	//
	// **2 ポイントしか違わない。** この上限は実負荷で足りており、引き上げても
	// 付与率の動く余地は 1.7% しかない。経緯・計算・測り方は
	// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md`。
	//
	// 上限そのものは**残す** —— 監視ルートが広く設定された配備
	// （`C:\` を丸ごと、など）では、これが最後の歯止めになる。
	fileActorMax = 4096

	// fileActorEvictLogEvery は満杯の警告を出す最短間隔。
	//
	// ★**件数で間引くと、害の無い警告でログが埋まる。** 以前は 1,000 件ごとに
	// 出していた。押し出しは上のとおり定常的に起きるので、ENDPOINT-01 の
	// `agent.log` 3,740 行のうち **1,791 行（48%）がこの警告**になり、
	// 他の行が読めなくなっていた。外れの標本を件数から時間に変えたのと同じ型
	// （`fileActorMissSampleEvery` のコメント）。
	//
	// 引き当て実績（`fileActorStatsInterval`）と同じ間隔にしてある。満杯かどうかと
	// 付与率が同じ周期で並ぶので、**1 か所で突き合わせられる**。
	fileActorEvictLogEvery = fileActorStatsInterval
)

type fileActorEntry struct {
	pid uint32
	at  time.Time
	// seq は shelfOrder が振った番号。列の項目がまだこの控えを指しているかを
	// 見分ける（上書き・引き当てで消えた控えの項目は読み飛ばす）。0 は列を
	// 通っていない控え（試験が棚へ直に書いたもの）。
	seq uint64
}

var (
	fileActorMu sync.Mutex
	fileActors  = make(map[string]fileActorEntry, 256)
	// fileActorOrder は fileActors に入れた順。満杯のときの最古探しと期限切れ
	// 掃除を、走査ではなく先頭から外す操作にする（shelf_order.go）。
	fileActorOrder shelfOrder[string]

	// 監視ルートの NT パス（小文字）。**ここに無いパスは控えない。**
	fileActorRoots []string
)

// ─── 引き当ての実績 ─────────────────────────────────────────────────────
//
// **「利用者名が空」には理由が 4 通りあり、外からは区別が付かない。**
// 実際 2026-09-15 の検証環境では CREATE 13,314 件のうち名前が付いたのは
// 31 件（0.23%）で、しかも**両日とも深夜 2 時に集中**していた —— ホストが
// 暇な時間帯だけ当たっている形である。原因が「棚が溢れて控えられていない」
// のか「引き当ての時点で期限切れ」なのかは、**サーバ側のデータでは永久に
// 分からない**。数えるところを作らないと、次も同じ場所で止まる。
var (
	fileActorRecorded atomic.Uint64 // 控えた
	fileActorSkipped  atomic.Uint64 // 監視ルート外なので控えなかった
	fileActorEvicted  atomic.Uint64 // 満杯で最古を押し出した
	fileActorMatched  atomic.Uint64 // 引き当てられた
	fileActorMissed   atomic.Uint64 // 引き当てで控えが無かった
	fileActorExpired  atomic.Uint64 // 控えはあったが期限切れだった
)

// FileActorStats は引き当ての実績を返す。**運用で読むためのもの。**
func FileActorStats() (recorded, skipped, evicted, matched, missed, expired uint64) {
	return fileActorRecorded.Load(), fileActorSkipped.Load(), fileActorEvicted.Load(),
		fileActorMatched.Load(), fileActorMissed.Load(), fileActorExpired.Load()
}

// fileActorStatsInterval は実績を出す間隔。
const fileActorStatsInterval = 10 * time.Minute

// startFileActorStatsReporter は引き当ての実績を定期的にログへ出す。
//
// ★★**数えるだけ作って、読む側を書かないと意味が無い。**
// 最初の実装ではまさにこれをやった —— `FileActorStats` を定義だけして
// 呼ぶ側が無く、エクスポートされているので lint も通り、**カウンタは
// どこからも読めなかった**。その結果、検証端末で 96 時間にわたり利用者名が
// 0 件だったとき、「記録していない」のか「記録しているが引き当てが外れる」
// のかを、サーバ側のデータからも端末のログからも区別できなかった。
//
// 出すのは 6 つ揃えて 1 行。**別々の行にしない** —— 比が意味を持つ数字で、
// recorded が 0 なら購読側、recorded>0 で matched が 0 なら引き当て側と、
// 並んで初めて切り分けられる。
func startFileActorStatsReporter(ctx context.Context) {
	GoSupervised(func() {
		t := time.NewTicker(fileActorStatsInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				recorded, skipped, evicted, matched, missed, expired := FileActorStats()
				slog.Info("ファイル実行主体の引き当て実績",
					"recorded", recorded, // 控えた（＝ETW から届いて監視ルート内だった）
					"skipped", skipped, // 監視ルート外で控えなかった
					"evicted", evicted, // 棚が満杯で押し出した
					"matched", matched, // 引き当てられた
					"missed", missed, // 控えが無かった
					"expired", expired, // 控えはあったが期限切れ
					// 待ってから当たった分（matched の内数）。**競合を待つ修正が
					// 効いているかは、これが伸びるかで測る**。
					"matched_late", fileActorMatchedLate.Load(),
					// 待ち行列が溢れ、待たずに送った分（その分は外れに数える）。
					"deferred_overflow", fileActorDeferredOverflow.Load(),
					// 削除・名前変更（file_actor_ops.go）。**op_missed には
					// 原理的に引けないもの（移動元の削除・変更前の名前・
					// ごみ箱への移動）が入る**ので、0 にはならない。
					//
					// ★**4 つ揃えて読む。** 内訳の読み方は
					// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md`
					// の 7 節:
					//   op_expired が大きい → 待ちが短い／待ち行列の先頭詰まり
					//   op_evicted が大きい → 棚 1024 の押し出し（大量削除）
					//   どちらも小さい      → 残りは構造的な天井（直すものは無い）
					"op_recorded", fileOpRecorded.Load(),
					// ★**読む側を書かないと意味が無い**（この関数の上の注記）。
					// ルート外で捨てた分。`op_missed` が増えたとき、控えが
					// 棚に入らなかったのか、入ったが引かれる前に消えたのかを
					// 分ける唯一の数字である（17 節）。
					"op_skipped", fileOpSkipped.Load(),
					"op_matched", fileOpMatched.Load(),
					// ★**op_matched の内数**（待ち行列で待ってから当たった分）。
					// 残り（op_matched − op_matched_late）が通知の瞬間に当たった分。
					// これが無い間、ops を待たせる意味がどれだけあるかを
					// 実績行から読めなかった（`fileOpMatchedLate` のコメント）。
					"op_matched_late", fileOpMatchedLate.Load(),
					"op_missed", fileOpMissed.Load(),
					// 控えはあったが期限切れだった。**長らく数えていなかった** ——
					// これが無いと op_matched + op_missed が RDCW の件数に一致せず、
					// 差が黙って消える（fileOpExpired のコメント）。
					"op_expired", fileOpExpired.Load(),
					"op_evicted", fileOpEvicted.Load(),
					// ★★**待ち行列が溢れた分の付与率**（13-5 の 3。
					// `file_actor_overflow.go`）。`fileActorDeferredCap` を
					// 上げるかどうかを決めるための計器で、**3 つ揃えて読む**:
					//
					//	op_overflow           ops 側で溢れた件数（母集団）
					//	op_overflow_sampled   そのうち標本にした件数（分母）
					//	op_overflow_recorded  待てていれば当たっていた件数（分子）
					//
					// ★**`deferred_overflow` を分母にしないこと** —— あちらは
					// 作成と ops の合計である（起点の違う量）。
					//
					// ★★**`recorded / sampled` は下限**である（期限に 1 度しか
					// 棚を見ないので、引かれた・押し出された分は入らない）。
					// **ほぼ 0 でも「上げても意味が無い」の証明にはならない** ——
					// `op_evicted` が 0 であることを併せて確かめること。
					"op_overflow", fileOpOverflow.Load(),
					"op_overflow_sampled", fileOpOverflowSampled.Load(),
					"op_overflow_recorded", fileOpOverflowRecorded.Load(),
				)
				// ★**残差の内訳を別の行で出す**（25-9-2）。実績行に混ぜないのは、
				// 鍵が長くて 1 行が読めなくなるのと、**実績行の書式を変えない**
				// ため（`scripts/etw-cost-read-attribution.ps1` が読んでいる）。
				//
				// これが要る理由: 2 台で残差が 4.1% 対 0.7% と 6 倍違い、差の
				// 所在がパスの分布に見えた（25-9-2）。**標本からは出せない** ——
				// 標本は 2 つの門で間引かれている（25-7-a）。
				// ★★**表の上限と同じ数を出す。** 以前は 8 件で、**`other=0` を
				// 「全件表示」と読む誤りを招いた**（25-13-5）—— `other` は
				// **表（64 件）から溢れた数**であって、**出力から外れた行は
				// 数えない**。`distinct=28` の実測で 8 件しか見えていないのに
				// 「28 件すべてが SSM」と書いた。
				//
				// **2 つの上限を 1 つにすれば、その読み違えは起きない** ——
				// `other=0` なら本当に全件が並ぶ。1 行は長くなるが（64 件 ×
				// 長いパス）、読むのは機械で、実績行の書式は変えていない。
				mTop, mOther, mDistinct, eTop, eOther, eDistinct := residualKeyLines()
				if len(mTop) > 0 || mOther > 0 || len(eTop) > 0 || eOther > 0 {
					slog.Info("引き当てを外した鍵の内訳（上位・順 22）",
						// `<件数> <鍵>` の列。件数は**間引く前の累計**。
						"top", mTop,
						// 表に入れなかった鍵の合計。**表は「最初に現れた 64 件」**
						// なので、ここが大きいほど表の網羅性は低い
						// （`fileOpMissByKey` の注記）。
						"other", mOther,
						// 表に載っている鍵の数（上限 64）。
						"distinct", mDistinct,
						// ★★**期限切れ側も同じ行に出す。** 残差は 2 つの経路から
						// 来る（`op_missed` ＋ `op_expired`）のに、最初は前者しか
						// 数えていなかった。実測では**期限切れが残差の 64%** で、
						// **大きい側が見えていなかった**（`noteOpExpiredKey`）。
						// ★**2 つを足して残差になる。** 片方だけで「残差の内訳」と
						// 読まないこと。
						"top_expired", eTop,
						"other_expired", eOther,
						"distinct_expired", eDistinct,
						// ★**期限切れ**までの遅れの刻み（25-13-5）。`op_expired` は
						// 「引き当てが来なかった」ではなく「TTL より後に来た」なので、
						// **残る問いは「なぜ遅れたのか」**である。平均は持たない
						// （1 件の 10 分と 100 件の 6 秒が同じ値になる）。
						"expired_lag_5_10s", fileOpExpiredLag5to10.Load(),
						"expired_lag_10_30s", fileOpExpiredLag10to30.Load(),
						"expired_lag_30s_plus", fileOpExpiredLag30plus.Load(),
						"expired_lag_max_ms", fileOpExpiredLagMaxMs.Load(),
					)
				}
			}
		}
	})
}

// fileActorDisabled はファイル監視を切った構成で、控えること自体をやめる印。
//
// ★**ファイル監視を切ると、控えを引き当てる相手がいない。** 監視ルートは
// `WindowsFileCollector.Start` が設定するが、`file_monitoring = false` では
// その Start が呼ばれない。ルート未設定は下の `underWatchedRoot` で
// 「全部控える」に倒れる（起動直後の競合に対する意図的な安全策 —— 収集器は
// 別々の goroutine で並行に起動するので、ルートより先に ETW が届きうる）。
// 結果、**誰も引き当てない棚に、ホスト上の全ファイル作成（毎秒数百〜数千件）を
// 控え続けていた。** 統計行を出すのも Start なので、その様子はログにも出ない。
//
// 安全策の既定には触らず、「相手がいない」ことを明示的に伝える口にした。
var fileActorDisabled atomic.Bool

// DisableFileActorRecording は、ファイル監視を動かさない構成で呼ぶ。
// 起動時に 1 度だけ、ファイル監視を始めないと決めたところで呼ぶこと。
func DisableFileActorRecording() {
	fileActorDisabled.Store(true)
	slog.Info("ファイル監視が無効なので、ファイル実行主体の記録を止めました")
}

// setFileActorRoots は控える対象を監視ルートの下だけに絞る。
//
// ★**これが無い間、ETW 側はホスト上の全ファイル作成を控えようとしていた。**
// Kernel-File の CREATE はファイルの「作成」だけでなく「オープン」でも飛ぶので、
// 何もしていない Windows でも毎秒数百〜数千件になる。棚は 4,096 件・期限 5 秒
// なので、**忙しい時間帯は常に満杯**で、以前の実装はその間の控えを丸ごと
// 捨てていた（満杯なら記録せず return していた）。監視していないパスのために
// 棚を使い切り、監視しているパスの実行主体を失う形になっていた。
//
// 引数は DOS パス（`C:\Users` など）。NT パスに直して前方一致に使う。
func setFileActorRoots(dosRoots []string) {
	roots := make([]string, 0, len(dosRoots))
	for _, r := range dosRoots {
		if r == "" {
			continue
		}
		roots = append(roots, strings.ToLower(dosPathToNT(r)))
	}
	fileActorMu.Lock()
	fileActorRoots = roots
	fileActorMu.Unlock()
	slog.Info("ファイル実行主体の記録対象を監視ルートに絞りました", "roots", len(roots))
}

// underWatchedRoot は key（小文字の NT パス）が監視ルートの下かを返す。
// ルートが未設定なら true —— **絞り込みが効かないより、控え漏れの方が悪い**。
// 設定は WindowsFileCollector.Start が必ず行う。
func underWatchedRoot(key string) bool {
	if len(fileActorRoots) == 0 {
		return true
	}
	for _, r := range fileActorRoots {
		if strings.HasPrefix(key, r) {
			return true
		}
	}
	return false
}

// recordFileActor は ETW が見たファイル作成の実行主体を控える。
//
// **ここで利用者名まで解決しない。** ホスト上の全作成が通るので、1 件ごとに
// OpenProcess を叩くと監視していないパスのために払うことになる。名前は
// 引き当てるときに解決する（`takeFileActor`）。
//
// 鍵は NT デバイスパス（`\Device\HarddiskVolumeN\...`）のまま小文字化して使う。
// **ここで DOS パスに直さない** —— `ntPathToDOS` は 26 回 `QueryDosDevice` を
// 呼ぶので、全作成に対して払うには高すぎる。変換は引き当て側で 1 回だけ行う。
func recordFileActor(ntPath string, pid uint32) {
	if pid == 0 || ntPath == "" || fileActorDisabled.Load() {
		return
	}
	key := strings.ToLower(ntPath)
	fileActorMu.Lock()
	defer fileActorMu.Unlock()
	// 時刻は錠の中で取る。列の順（＝入れた順）と時刻の順を一致させるため
	// （shelfOrder は「先頭ほど古い」に乗っている）。
	now := time.Now()

	// **監視していないパスのために棚を使わない。** ここが全体の効き所で、
	// ホスト全体の作成のうち、実際に引き当てに使われるのはごく一部である。
	if !underWatchedRoot(key) {
		fileActorSkipped.Add(1)
		return
	}

	// 同じパスの控え直しは上書きで、棚は増えない。押し出す理由が無い
	// （以前は満杯なら上書きでも 1 件押し出し、生きた控えを無駄に捨てていた）。
	_, overwrite := fileActors[key]
	if !overwrite && len(fileActors) >= fileActorMax {
		// ★**走査しない。** 以前はここで棚を 2 回全走査しており、満杯のあいだ
		// 1 件 約 535µs かかって ETW の消費スレッドを詰まらせていた
		// （shelf_order.go の注記。Inspector の 6 時間ごとの波で
		// EventsLost 47 万件）。
		sweepExpiredFileActorsLocked(now)
		if len(fileActors) >= fileActorMax {
			oldestKey, ok := oldestFileActorLocked()
			if !ok {
				return
			}
			delete(fileActors, oldestKey)
			n := fileActorEvicted.Add(1)
			noteEvictRateAt(now)
			if window, inWindow, peakPerSec, ok := shouldLogEvictAt(now, n); ok {
				slog.Warn("ファイル実行主体の控えが満杯です（最古を押し出しました）",
					"evicted_total", n,
					// ★**棚の深さは最大レートで見る。**
					// 満杯のあいだはほぼ全ての記録が 1 件を押し出すので
					// R ≒ 押し出しレート、棚の深さは Δ = max / R。
					// Δ が 100ms を大きく上回っていれば、押し出しは実行主体を
					// 奪っていない（fileActorMax 参照）。
					//
					// **読むのは evicted_peak_per_sec の方。**
					// evicted_in_window / window_ms は窓の平均で、静かな時間を
					// 含むと小さく出る（実測で 27 倍外した。noteEvictRateAt 参照）。
					"evicted_peak_per_sec", peakPerSec,
					// 平均。R の**下限**として残す。
					// 以前は 1,000 件ごとに出していたので、R を知るには連続する
					// 2 行の差を取る必要があり、しかも 1 行目（起動直後）には
					// 対になる行が無かった。
					"evicted_in_window", inWindow,
					"window_ms", window.Milliseconds(),
					"size", len(fileActors), "max", fileActorMax,
					// 押し出しだけでは喪失にならないことを、読む側がここで分かるように。
					"note", "押し出し自体は喪失ではありません。付与率は引き当て実績の matched を見ること")
			}
		}
	}
	fileActors[key] = fileActorEntry{pid: pid, at: now, seq: fileActorOrder.push(key)}
	fileActorOrder.compact(fileActorMax, fileActorLive)
	fileActorRecorded.Add(1)
}

// fileActorLive は列の項目（key, seq）がまだ棚の控えを指しているか。
// fileActorMu を握って呼ぶ。
func fileActorLive(key string, seq uint64) bool {
	e, ok := fileActors[key]
	return ok && e.seq == seq
}

// sweepExpiredFileActorsLocked は期限切れの控えを**前から**外す。列は時刻順
// なので、期限切れは先頭に固まっている。fileActorMu を握って呼ぶ。
func sweepExpiredFileActorsLocked(now time.Time) {
	for {
		k, ok := fileActorOrder.oldest(fileActorLive)
		if !ok || now.Sub(fileActors[k].at) <= fileActorTTL {
			break
		}
		delete(fileActors, k)
		fileActorOrder.dropHead()
	}
	if fileActorOrder.len() == 0 && len(fileActors) >= fileActorMax {
		// 列を通っていない控えで埋まっている（試験が棚へ直に書いた形）。
		// 本番の経路では起きない。以前と同じ全走査で正しさだけ保つ。
		for k, v := range fileActors {
			if now.Sub(v.at) > fileActorTTL {
				delete(fileActors, k)
			}
		}
	}
}

// oldestFileActorLocked は最古の控えの鍵を返す。列の先頭が答えで、列が空の
// とき（列を通っていない控えだけのとき）だけ走査する。fileActorMu を握って呼ぶ。
func oldestFileActorLocked() (string, bool) {
	if k, ok := fileActorOrder.oldest(fileActorLive); ok {
		fileActorOrder.dropHead()
		return k, true
	}
	oldestKey, oldestAt, found := "", time.Time{}, false
	for k, v := range fileActors {
		if !found || v.at.Before(oldestAt) {
			oldestKey, oldestAt, found = k, v.at, true
		}
	}
	return oldestKey, found
}

// takeFileActor は dosPath を作成した利用者名を返し、控えを**消す**。
//
// 消すのは、同じパスへの後続の操作（modify / delete）に作成者を貼り付けない
// ためである。**触った人が同じとは限らない。** 分からないものは空で返す。
//
// 取れないときに空を返すのは仕様である。空文字を名前として流すと、検知側は
// 「不明」ではなく**「空文字という名前の利用者」**として扱い、全端末・全プロセスの
// file イベントが架空の 1 人に合流して、実在の利用者の異常が薄まって消える。
// 上流（ingestion）は空のキーを落とすので、空のまま返してよい。
func takeFileActor(dosPath string) (string, uint32) {
	if dosPath == "" {
		return "", 0
	}
	key := lookupKeyFor(dosPath)
	entry, ok := popFileActor(key)
	if !ok {
		noteFileActorMiss(key, dosPath)
		return "", 0
	}
	return resolveFileActor(entry)
}

// takeFileActorNow は 1 回だけ引く。**外れを記録しない。**
//
// ok=false は「まだ棚に無い」。呼ぶ側（遅延の待ち行列）は、期限まで待って
// 引き直し、それでも無ければそのとき初めて外れとして記録する。ここで記録すると、
// 1 件の作成が引き直しの回数だけ「外れ」に数えられる。
//
// 控えがあって期限切れだった場合は ok=true で返す（引き直しても若返らない）。
func takeFileActorNow(dosPath string) (name string, pid uint32, ok bool) {
	if dosPath == "" {
		return "", 0, false
	}
	entry, found := popFileActor(lookupKeyFor(dosPath))
	if !found {
		return "", 0, false
	}
	name, pid = resolveFileActor(entry)
	return name, pid, true
}

// popFileActor は key の控えを取り出して**消す**。件数には触らない。
func popFileActor(key string) (fileActorEntry, bool) {
	fileActorMu.Lock()
	defer fileActorMu.Unlock()
	entry, ok := fileActors[key]
	if ok {
		delete(fileActors, key)
	}
	return entry, ok
}

// resolveFileActor は取り出した控えを利用者名と PID に直し、件数を付ける。
func resolveFileActor(entry fileActorEntry) (string, uint32) {
	if time.Since(entry.at) > fileActorTTL {
		fileActorExpired.Add(1)
		return "", 0
	}
	fileActorMatched.Add(1)
	name, err := usernameForPID(entry.pid)
	if err != nil {
		// **PID は返す。** 名前が引けなかっただけで、実行主体は分かっている
		// （既に終了したプロセスでは OpenProcess が失敗する）。PID だけでも
		// 「誰が触ったか分からない」よりは追える。
		return "", entry.pid
	}
	return name, entry.pid
}

// noteFileActorMiss は外れを 1 件記録し、間引いて標本を出す。
//
// ★**外したときは、鍵の実物を控えのいくつかと並べて出す。**
//
// 件数だけでは直せない。実測 (2026-09-24, WIN-ENDPOINT-01):
//
//	recorded=77687 matched=79  missed=784
//	recorded= 6881 matched= 3  missed= 74
//	recorded= 4545 matched= 0  missed= 47
//
// 「控えは大量にあるのに引き当てられない」ところまでは分かったが、
// **どの鍵で引いてどの鍵が控えてあったかが残っていない**ので、
// 形が違うのか、同じ形で別のパスなのかを外から区別できなかった。
// これは #1200 で直した欠落（数えるだけで読む側が無い）と同じ型が、
// 一段深いところに残っていたもの。
//
// 全部は出さない（毎秒数百件になりうる）。標本だけ出す。
//
// ★★**最初の版（#1258）は、保証した 1 件目を自分で握り潰していた。**
// 「控えが空なら出さない」という門を付けていたため、**起動直後で棚が
// まだ空のときに最初の外れが起きると、その 1 件が消えた。** 次の標本は
// 500 件目だったが、実測ではプロセスの寿命内に 437 件しか外れず、
// **1.4.16 の 1 時間半で標本は 0 行**だった。検査は間引きの判定と鍵の
// 選び方を別々に見ていて、**空の棚で実際に出るか**を見ていなかった。
//
// 直したのは 2 点:
//   - **門を外した。** 控えが空であること自体が答えになる（held=0）
//   - 件数ではなく**時間で**間引く。外れの頻度は環境で桁が変わる
//     （検証端末で 10 分に 40〜60 件）ので、件数の節目は来ないことがある
func noteFileActorMiss(key, dosPath string) {
	fileActorMissed.Add(1)
	if !shouldSampleMissAt(time.Now()) {
		return
	}
	fileActorMu.Lock()
	size := len(fileActors)
	sample := newestActorKeys(fileActorMissSampleKeys)
	fileActorMu.Unlock()

	slog.Info("ファイル実行主体を引き当てられませんでした（標本）",
		"lookup_key", key, // 引いた鍵（DOS→NT 変換後・小文字）
		"dos_path", dosPath, // 変換前
		// DOS→NT 変換が効いたか。**効いていなければ鍵は DOS のまま**で、
		// NT パスで控えた棚とは決して一致しない。
		"nt_converted", strings.HasPrefix(key, `\device\`),
		"held", size, // いま控えている件数（0 でも出す）
		"recent_keys", sample, // 控えのうち新しいもの
	)
	// ★**外した鍵が、あとから棚に入ったかを見る。**
	//
	// 1.4.17 の標本で、引いた鍵と控えの鍵は**同じ形**だと分かった
	// （nt_converted=false は 76 件中 0 件、ボリュームも表記も一致）。
	// 残る問いは「**そのパスの控えが遅れて来るのか、そもそも来ないのか**」:
	//
	//   - 遅れて来る → ReadDirectoryChangesW の通知が ETW の CREATE より
	//     先に届く**競合**。引き当てを少し遅らせれば直る
	//   - 来ない     → ETW がその作成を見ていない（購読の範囲の問題）
	//
	// 標本のときだけ（1 分に 1 回）なので、費用は無視できる。
	// **挙動は変えない** —— 見るだけで、あとから来た控えを引き当てたりしない。
	missAt := time.Now()
	waited := fileActorLateCheck
	time.AfterFunc(waited, func() { logRecordedAfter(key, missAt, waited) })
}

// logRecordedAfter は「missAt で外した key が、あとから控えられたか」を 1 行書く。
//
// ★**`time.AfterFunc` の中身を括り出してある。** 中に置いたままだと、
// 「外れ → 控え → 照会」の順を検査から作れない —— 照会が発火するのは控えを
// 置く**行とは無関係に** `fileActorLateCheck` 後なので、機械が止まれば控えより
// 先に発火する。実測 (2026-11-10〜11、この機): `waited_ms=80` の照会が
// **1,066ms 後**に発火し、`TestALateRecordIsReportedAsRecordedLater` が
// `recorded_later=false` / `lag_ms=0` で落ちた。待ち時間を延ばすのは
// 「この機がどれだけ止まるか」を閾値にすることなので、順序の方を検査が
// 支配できるようにした（`offerOp` が `now` を受け取るのと同じ考え方）。
//
// **照会が時間で発火すること自体**は
// `TestAMissingRecordIsReportedAsNotRecordedLater` が見ている（控えを置かない
// 側なので競合しない）。
//
// ★`waited` を**引数で受ける**。`fileActorLateCheck` をここで直接読むと、
// 検査が「時間での発火を止める」ために同じ変数を延ばしたとき、固定したい計器の
// 行が「1 時間待った」と名乗ってしまう（実測で `waited_ms=3600000`）。
// 名乗る値は**そのタイマーを仕掛けたときの待ち時間**であって、いま変数に
// 入っている値ではない。
func logRecordedAfter(key string, missAt time.Time, waited time.Duration) {
	later, lag := recordedAfter(key, missAt)
	slog.Info("引き当てを外した鍵が、あとから控えられたか（標本）",
		"lookup_key", key,
		"recorded_later", later, // true なら競合、false なら ETW が見ていない
		"lag_ms", lag.Milliseconds(), // 外してから控えが来るまで
		"waited_ms", waited.Milliseconds(),
	)
}

// lookupKeyFor は引き当て側の鍵を作る。
//
// **記録側と 1 か所で揃えるために括り出してある。** 記録側は ETW が渡す
// NT パスを小文字にしただけなので、こちらも DOS→NT に直してから小文字化する。
// 片方だけ変えると引き当てが全部外れ、しかも件数にしか出ない。
func lookupKeyFor(dosPath string) string {
	return strings.ToLower(dosPathToNT(dosPath))
}

// fileActorMissSampleEvery は外れの標本を出す最短間隔。
//
// **最初の外れは必ず出す**（直前の標本が無いので）。以後はこの間隔に 1 回。
// 件数で間引くと、外れが少ない環境では節目が来ずに沈黙する（実際にそうなった）。
const fileActorMissSampleEvery = time.Minute

// lastMissSampleAt は最後に標本を出した時刻（UnixNano。0 = まだ出していない）。
var lastMissSampleAt atomic.Int64

// 1 回の標本で並べる控えの数。**1 本では形の違いを読み取れない**
// （たまたまその 1 本が別ボリュームだった、が区別できない）。
const fileActorMissSampleKeys = 3

// fileActorLateCheck は、外した鍵があとから控えられたかを見るまでの時間。
//
// ETW のリアルタイム配送はバッファを経由し、既定で 1 秒前後遅れうる。
// それより十分長く、かつ期限（fileActorTTL = 5 秒）より短く取る —— 長すぎると、
// 遅れて来た控えが**別の外れの鍵と偶然一致した**のか区別しにくくなる。
// 検査で縮められるよう変数にしてある。
var fileActorLateCheck = 3 * time.Second

// recordedAfter は key が since より**後に**控えられたかと、その遅れを返す。
//
// since より前の控えは数えない。それがあったなら、そもそも外れていない。
// 呼ぶ側は fileActorMu を握らないこと。
func recordedAfter(key string, since time.Time) (bool, time.Duration) {
	fileActorMu.Lock()
	e, ok := fileActors[key]
	fileActorMu.Unlock()
	if !ok || !e.at.After(since) {
		return false, 0
	}
	return true, e.at.Sub(since)
}

// ─── 満杯の警告の間引き ──────────────────────────────────────────────────

// 最後に満杯の警告を出した時刻と、そのときの累計。それに窓の中の最大レートを
// 測るための 1 秒バケツ。**どれも `fileActorMu` の下でだけ触る**（呼ぶのは
// recordFileActor の押し出しの枝だけで、そこは錠を握っている）。外れの標本側
// （`lastMissSampleAt`）が atomic なのは、あちらが錠の外から呼ばれるためで、
// ここは事情が違う。
var (
	lastEvictLogAt    time.Time
	lastEvictLogTotal uint64

	// 窓の中の最大レートを測る 1 秒バケツ。
	evictBucketAt    time.Time
	evictBucketCount uint64
	evictPeakPerSec  uint64
)

// noteEvictRateAt は押し出し 1 件を 1 秒バケツに数える。
//
// ★**窓の平均だけでは足りない**（実測 2026-10-15、ENDPOINT-01）。
// `evicted_in_window / window_ms` は**警告から警告まで**の平均なので、
// 静かな時間を含むと実際のレートより小さく出る。実測では窓の平均 22 件/秒に
// 対し、**実際は 10 分以内に 350,286 件（≥ 584 件/秒）**だった —— 27 倍の差で、
// この数字から棚の深さ Δ = max/R を読むと**安全側に大きく外す**。
//
// そこで秒ごとに数え、窓の中の最大を別に持つ。押し出しが起きたときにしか
// 動かないので、静かな時間の費用はゼロ。
//
// 呼ぶ側が fileActorMu を握っていること。
func noteEvictRateAt(now time.Time) {
	if evictBucketAt.IsZero() || now.Sub(evictBucketAt) >= time.Second {
		if evictBucketCount > evictPeakPerSec {
			evictPeakPerSec = evictBucketCount
		}
		evictBucketAt, evictBucketCount = now, 0
	}
	evictBucketCount++
}

// shouldLogEvictAt は now の押し出しを警告に出すかを返す。
//
// 出すときは、前回の警告からの経過・その間に押し出した件数・**窓の中の
// 最大レート（件/秒）**を返す。**1 行で R と棚の深さが読めるようにするため**で、
// これが無いと読む側は連続する 2 行の差を取ることになる。
//
// `peakPerSec` は出したら 0 に戻す（次の窓の最大を測り直すため）。進行中の
// バケツはまだ 1 秒経っていないので、**進行中の分は過小評価になりうる**
// （最後の 1 秒ぶんだけ）。
//
// **最初の押し出しは必ず出す**（棚が初めて飽和した時刻が分かる）。その 1 行は
// 前回が無いので window=0 / inWindow=total になる。
//
// 呼ぶ側が fileActorMu を握っていること。
func shouldLogEvictAt(now time.Time, total uint64) (window time.Duration, inWindow, peakPerSec uint64, ok bool) {
	if !lastEvictLogAt.IsZero() && now.Sub(lastEvictLogAt) < fileActorEvictLogEvery {
		return 0, 0, 0, false
	}
	if !lastEvictLogAt.IsZero() {
		window = now.Sub(lastEvictLogAt)
		inWindow = total - lastEvictLogTotal
	} else {
		inWindow = total
	}
	peakPerSec = evictPeakPerSec
	if evictBucketCount > peakPerSec {
		peakPerSec = evictBucketCount
	}
	// ★**進行中のバケツも一緒に捨てる。** 最大だけ 0 に戻して
	// `evictBucketCount` を残すと、**いま報告した秒が次の窓の最大として
	// もう一度出る**。バーストの窓が peak=500 を出した直後、ほぼ静かな窓も
	// 500 を出すことになり、**この欄を足した目的（Δ = max/R を読む）が
	// 裏返る**。進行中の秒は窓をまたいで分かれるが、それは上に書いた
	// 「最後の 1 秒ぶんの過小評価」の範囲。
	evictPeakPerSec = 0
	evictBucketAt, evictBucketCount = time.Time{}, 0
	lastEvictLogAt, lastEvictLogTotal = now, total
	return window, inWindow, peakPerSec, true
}

// shouldSampleMissAt は now の外れを標本にするか。
//
// **CAS で取り合う。** 同時に外れた 2 つが両方「出してよい」と判断すると、
// 間隔の約束が破れる。取れた方だけが出す。
func shouldSampleMissAt(now time.Time) bool {
	n := now.UnixNano()
	for {
		last := lastMissSampleAt.Load()
		if last != 0 && n-last < int64(fileActorMissSampleEvery) {
			return false
		}
		if lastMissSampleAt.CompareAndSwap(last, n) {
			return true
		}
	}
}

// newestActorKeys は控えのうち新しい順に limit 件の鍵を返す。
//
// **呼ぶ側が fileActorMu を握っていること。** 標本のときしか呼ばないので、
// 上限 4,096 件を舐める費用は許容している。
func newestActorKeys(limit int) []string {
	if limit <= 0 || len(fileActors) == 0 {
		return nil
	}
	type kv struct {
		k  string
		at time.Time
	}
	all := make([]kv, 0, len(fileActors))
	for k, v := range fileActors {
		all = append(all, kv{k, v.at})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.After(all[j].at) })
	if len(all) > limit {
		all = all[:limit]
	}
	out := make([]string, 0, len(all))
	for _, e := range all {
		out = append(out, e.k)
	}
	return out
}

// ─── DOS パス → NT デバイスパス ──────────────────────────────────────────

var (
	driveMapMu  sync.RWMutex
	driveMap    map[string]string // "c:" → `\device\harddiskvolume3`
	driveMapAt  time.Time
	driveMapTTL = 5 * time.Minute
)

// dosPathToNT は `C:\x\y` を `\Device\HarddiskVolumeN\x\y` に直す。
// 直せなければ入力をそのまま返す（引き当てが外れるだけで、害は無い）。
//
// ドライブの割り当ては滅多に変わらないので対応表を持つ。ただし USB や
// ネットワークドライブは接続中に増えるので、期限を切って引き直す。
func dosPathToNT(p string) string {
	if len(p) < 2 || p[1] != ':' {
		return p
	}
	drive := strings.ToLower(p[:2])
	dev, ok := deviceForDrive(drive)
	if !ok {
		return p
	}
	return dev + p[2:]
}

func deviceForDrive(drive string) (string, bool) {
	driveMapMu.RLock()
	fresh := driveMap != nil && time.Since(driveMapAt) < driveMapTTL
	if fresh {
		dev, ok := driveMap[drive]
		driveMapMu.RUnlock()
		return dev, ok
	}
	driveMapMu.RUnlock()

	driveMapMu.Lock()
	defer driveMapMu.Unlock()
	// 待っている間に別の goroutine が作り直していることがある。
	if driveMap == nil || time.Since(driveMapAt) >= driveMapTTL {
		driveMap = buildDriveMap()
		driveMapAt = time.Now()
	}
	dev, ok := driveMap[drive]
	return dev, ok
}

func buildDriveMap() map[string]string {
	m := make(map[string]string, 4)
	buf := make([]uint16, 1024)
	for d := byte('A'); d <= 'Z'; d++ {
		drive := string(d) + ":"
		name, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		n, err := windows.QueryDosDevice(name, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		if dev := windows.UTF16ToString(buf); dev != "" {
			m[strings.ToLower(drive)] = strings.ToLower(dev)
		}
	}
	return m
}
