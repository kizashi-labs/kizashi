//go:build windows

package windows

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// 削除と名前変更の実行主体。
//
// ReadDirectoryChangesW は削除も名前変更も「パスと操作」しか報告しない。
// 作成については ETW Kernel-File の CREATE から実行主体を引いていたが
// （file_actor.go）、**削除と名前変更には何も付いていなかった**。検証端末
// WIN-ENDPOINT-02 の 24 時間（2026-09-28）:
//
//	CREATE  6,902 件  名前 6,868（99.5%）
//	DELETE  6,719 件  名前 0
//	RENAME      4 件  名前 0
//
// Kernel-File の DeletePath（イベント 26）と RenamePath（27）は、**パスと
// 本人の PID を直接運ぶ**（実測で確認）。作成と同じ「ETW で控え、RDCW で引く」
// 形がそのまま使える。量は少ない（同端末で 10 分に削除 20・名前変更 20）。
//
// ── 作成と違う点（実測 2026-09-28、10 分間） ─────────────────────────
//
//   - **ETW の方が先に来る。** 削除の突き合わせで遅れは中央値 −1ms・最大 +4ms。
//     作成（ETW が中央値 619ms 遅れる）のような競合はほぼ無いので、
//     待ち時間は短くてよい（fileOpRetryWindow）
//
//     ★★**この 1 行は後の実測で否定された（2026-11-05、doc 13-4）。**
//     先に来るのは **RDCW の通知**で、ETW の控えは**中位 221.5ms・最大
//     1,420ms 遅れて**届く。付与された ops は定常 253/253・バースト 68/68 が
//     **待ち行列の中の引き直しで**当たっており、通知の瞬間に当たったものは
//     **0 件**だった（13-2 / 13-3）。**「待ち時間は短くてよい」を根拠に
//     待ちを外さないこと**（13-5 の 1 で否決）。上の数字は 10 分・削除 40 件の
//     標本で、**向きを決めるには足りなかった**
//
//     ★★**「通知の瞬間に当たったものは 0 件」も母集団ごとの姿である**
//     （2026-11-23、doc 32-2）。同じ処方のバーストで `op_matched` 4,610 に
//     対し `op_matched_late` 4,583、5,976 に対し 5,739 —— **即時に当たる分が
//     実在する**（差 27 / 237）。**待ちを外してよいという話ではない**
//     （依然 99% 以上が待ち行列の中で当たっている）。詳しくは
//     `fileOpMatchedLate` の注記
//   - **引けないものがある。** ディレクトリをまたぐ移動は、RDCW では
//     「移動元の削除 + 移動先の作成」として届く。ETW の RenamePath が運ぶのは
//     **移動先**のパスだけなので、**移動元の削除は突き合わせられない**
//     （同じ 10 分で RDCW の削除 40 件中 20 件がこれ）。名前変更も RDCW は
//     変更前と変更後を別々に報告し、引けるのは**変更後**だけ
//   - 変更前のパスを得るには FileObject から開いたときの名前を引き直すしか
//     なく、それは実測で 24% 食い違った（FileObject は使い回される）。
//     **誤った実行主体を報告するより、空のままにする**
//
// 作成の棚（fileActors）とは分けて持つ。**操作の種類ごとに引く** —— 作成の
// 控えで削除を、削除の控えで作成を説明してはならない（触った操作が違う）。

type fileOpKind uint8

const (
	fileOpDelete fileOpKind = 1
	fileOpRename fileOpKind = 2
)

func (k fileOpKind) String() string {
	switch k {
	case fileOpDelete:
		return "delete"
	case fileOpRename:
		return "rename"
	}
	return "unknown"
}

type fileOpKey struct {
	kind fileOpKind
	path string // 小文字の NT パス（lookupKeyFor と同じ形）
}

// fileOpMax は削除・名前変更の控えの上限。上限は残す —— 大量削除
// （ランサムウェアの典型）のときに際限なく膨らませないため。
//
// ★**「作成より桁違いに少ない（実測 10 分で 40 件）ので小さくてよい」と
// 書いてあったが、その前提は負荷次第で崩れる。** 24 時間の実測
// （2026-10-14〜15、検証 Windows 2 台。`docs/results/live-20261008-windows-file-actor-shelf-overflow.md`
// の 7 節）では、控えの件数が**この上限 1024 に達していた**
// （外れの標本の `held`: 中央値 423・p90 893・最大 1024／1023）。
// 10 分で 40 件という見積りの 20 倍以上で、SSM エージェントのような
// 一時ファイルを高速に作り消しするものが 1 つ居れば届く。
//
// **それでも取りこぼしは出ていない**（`op_evicted` は両機とも 24 時間ゼロ）。
// 満杯の枝がまず TTL 掃除を走らせ、毎回それで足りているからで、
// 上限に達すること自体は害ではない。**上げる理由は無いが、「めったに
// 埋まらない」と読まれると `op_evicted` が増えたときに原因から外れる。**
// 同じ型の誤りを作成側の `fileActorMax` でも踏んでいる（#1462）。
//
// ★★**そして `op_evicted` が増えた。** 上の段落が警戒したとおりのことが
// 起きたので、ここに続きを書く。70.33 時間の実測
// （2026-10-16〜18、同じ 2 台。同じ doc の 9-3）:
//
//   - **422 区間（10 分刻み）のうち 1 区間だけ**で TTL 掃除が足りず、
//     **52,459 件**を押し出した（その区間に記録した 53,627 件の 97.8%）。
//     Visual Studio のインストーラが一時ツリーを 24 秒で消した窓である
//     （70 時間の記録 77,612 件の 69% がこの 10 分に来た）
//   - ★**その区間の付与率は 2.41%。** 同じ端末の他の時間は 41.14% で、
//     もう 1 台（押し出しゼロ）は 40.55%。**端末差ではなくこの 10 分が
//     原因**だった。上限に達するだけなら無害だが、**押し出しが始まると
//     その間の付与はほぼ全部落ちる**
//
// ピークは 52,459 / 23.9 秒 = **2,186 件/秒**。`fileOpRetryWindow`（当時 1 秒・
// 現在 2.5 秒）のあいだ引かれるのを待つ分を抱えるには **2,200 件以上**
// （2.5 秒なら 5,500 件以上）要るので、1024 はこの負荷では足りていない。
// **窓を 2.5 秒にした今も 8192 なら足りる**（順 25）。
//
// ★★**そこで 1024 → 8192 に上げた（#1731）。** #1727 はこの数字を出した
// ところで止め、「上げるなら**溢れさせて付与率が保たれることを示す検査と
// 一緒に**入れること」と条件を付けていた。その検査を入れたので上げている。
// 1 秒ぶん（2,200 件）では窓際なので 8192（実測ピークで**約 3.7 秒ぶん**）。
//
// **上限そのものは残す —— 大量削除で際限なく膨らませないため。** 1 件あたりは
// 鍵 24B（`fileOpKey`: kind + 文字列ヘッダ）＋ 値 32B（`fileActorEntry`: pid +
// `time.Time`）＋ NT パスの文字列本体（実測の標本は 100〜200B、`MAX_PATH` の
// 260B を最悪とする）＝ **約 316B/件**。8192 件で **約 2.6MB**、Go の map の
// 空き分を含めて **4MB 弱**が最悪ケース。1024 のときは 0.3MB だったので、
// 増える分は 2〜3MB である（agent の抑制閾値に対して無視できる）。
//
// 性質は検査で固定してある —— 実測のピークのレートで流して付与が落ちないことは
// `TestAFileOpBurstAtTheMeasuredPeakKeepsItsAttribution` が見ている
// （1024 では付与率 11.71% で落ちる）。**満杯そのものは落とさない**
// （`TestAFullFileOpShelfIsHarmlessUntilItEvicts`）。
//
// ★★**ただし実機では付与率は上がらなかった（2026-11-03、doc 10-5）。**
// 同じ母集団（VS の一時ツリー 27,163 ファイル）のバーストを両条件で起こした:
//
//	1024 … op_evicted +1,257、区間の付与率 2.29%（9-3 の 2.41% を再現）
//	8192 … op_evicted     +0、区間の付与率 1.63%
//
// **押し出しは消えるが、落ち方は変わらない。** バーストで効いているのは棚では
// なく、(1) ETW がそもそも運んでいないこと（RDCW の削除 8,881 件に対し控えは
// 2,496 件＝28%）と、(2) 待ち行列の溢れ（`deferred_overflow` が +4,678。穴 4）
// である。**9-3 の「棚が原因」は相関であって主因ではなかった。**
//
// だから、この定数を上げた根拠は「付与率が上がる」ではなく
// **「既知の失敗経路（押し出し）が消え、費用が 2〜3MB で済む」**だけである。
// それでも 8192 のままにした —— 実測ピーク 2,186 件/秒 に対し 1024 は
// **足りていないことが分かっており**、戻すのは不足だと知りながら残すことに
// なるから（判断と捨てた選択肢は doc 10-5-6）。
//
// ★**この定数に付与率の改善を期待しないこと。** 期待してよい効果は
// `op_evicted` が 0 になることだけである。**次に測るべきは棚ではない** ——
// ETW が運んでいない 72% と、`deferred_overflow` が示す待ち行列（穴 4）である。
//
// ★★**さらに後の実測で前提が変わった（2026-11-23、doc 32 節・32-4）。**
// 上の段落までの数字は**その版の母集団では正しい**。変わったのは母集団である
// —— 同じ処方・同じレートのバースト（27,000 件を `rmdir /s /q`、5,089 /
// 5,430 件/秒）を `1.4.52-rc.ovf` で起こすと、こうなった:
//
//	op_recorded  +54,308（13-3 では +121）
//	op_evicted   +20,290 / +24,986（この 8192 の棚で）
//	付与率        92.9% / 98.1%（13-3 では 0.47〜0.52%）
//
// ★**「ETW が運んでいない 72%」は、その版の母集団に対する値である。** 控えが
// 届くようになったので、この 72% を天井として持ち越せない。心当たりは順 7
// （`FILENAME`、15 節）だが**対照は取っていない**（32-2-1）。
//
// ★★**それでも「8192 では足りない」の根拠にはならない。** 押し出しが 1 区間に
// 2 万件出ている区間の付与率が 92.9〜98.1% —— 1〜2 節の**「押し出しの件数は
// 喪失の件数ではない」がここでも成り立っている**。
//
// ★**11-3 の「実測の需要 2,366〜2,391 件」も母集団が変わる前の測定**で、上の
// 「実測ピークで約 3.7 秒ぶん」も同じピーク（2,186 件/秒）から出した数である。
// **新しい母集団での需要はまだ測っていない。**
//
// ★**だから定数は動かさない。** 要るのは**棚側に「押し出した分の付与率」を
// 直接出す計器**で、待ち行列側で #2073 がやったのと同じ順序である（32-4）。
// **#1731 で推論のまま上げて効果が無かった道を、三度通らない。**
//
// 作成側の `fileActorMax`（4096）は**今回触っていない**。同じ型の判断が要るが、
// 作成側は 466 万件の押し出しのもとで 99.49% を保っており、**溢れが付与を
// 落としている証拠がまだ無い**（doc 9-7 の 6 行目・10-4 の 3 行目）。
const fileOpMax = 8192

// fileOpRetryWindow は、控えが見つからない削除・名前変更を待つ最長時間。
// 移動元の削除のように**原理的に引けないもの**もここで待つので、
// ここの値がそのまま削除・名前変更すべての送信の遅れの**上限**になる。
//
// 根拠は `docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の
// 19-3・20・21-3 節（順 25）。**値を動かす前にその 3 節を読むこと。**
//
//	  窓   観測できる遅れの被覆   相関の窓のずれ   溢れ始めるレート
//	1.0s            0%                 —            1,024 件/秒
//	2.0s         94.7%              ≤0.45%            512 件/秒
//	2.5s  ←      98.9%              ≤0.57%            410 件/秒
//	3.0s          100%              ≤0.67%            341 件/秒
//
// ★**2.5 秒を選んだ。** 3 秒なら観測できる分を全部覆えるが、残り 1.1% の
// ために溢れ始めるレートをさらに 69 件/秒 下げる取引になる。2.5 秒は
// **実測の p99 到着（2,478ms）を 22ms の余裕で覆い**、観測された最大の
// 到着（2,971ms）だけを外す。
//
// ★★**到着は通知からで、`lag_ms` とは起点が違う。** 19-2 の lag（p99
// 1,478ms・最大 1,971ms）は**外れを起点**に測った値で、外れが記録される
// のは「通知 ＋ そのときの窓（あの標本では 1 秒）」である。だから到着は
// `1,000 + lag` —— 19-3 の「窓 W が拾えるのは lag ≤ W − 1,000」と同じ関係。
// **lag をそのまま窓と比べないこと**（22-7 でそれを踏んだ）。
//
// 代償は 20 節で測った:
//
//   - **イベントが名乗る時刻は変わらない**（RDCW が通知の時点で打つ）
//   - **相関の窓の中の位置がずれる**。最短の窓 5 分に対し **0.57% 以下**
//     （21-3 の表）。agent は既に 500ms でバッチしている
//   - **定常の処理能力は落ちない。** 期限は `offerOp` の時点の絶対時刻で、
//     行列は FIFO なので、束の期限はほぼ同時に切れる（20-2 で実測）
//   - **バーストでの溢れは増える**が、増分は
//     `fileActorDeferredCap ×(1/1.0 − 1/2.5) = 614 件/秒` の**一定値**で、
//     しかも 1 秒でも既に負けている（実測ピーク 2,186 件/秒 に対し飲めるのは
//     47%。溢れた 10 分の付与率は 2.41%）。**窓の選択はそこを救わない**（21 節）
//
// ★★**7 節・11-1 の「延ばす案は否決」は、順 7 より前の母集団に対する結論**
// だった。当時は外れの 99.8% が「ETW がその操作を運んでいない」側で、
// 待ちを延ばしても来なかった。順 7（`FILENAME` キーワード、15 節・正規版
// 1.4.39）がイベント 10/11 を運ぶようにしたので、**その 99.8% の多くが
// 「来るが遅れて来る」に変わった** —— 17 節で `recorded_later` が 152 件中
// 149 件 true、19 節で p50 370 / p90 892 / max 1,971ms。**母集団が変わった
// ので結論も変わった。否決が誤りだったのではない。**
//
// 残るもの: 19-3 の **2.6% は打ち切り**（`fileActorLateCheck` が 3 秒で
// 見るのをやめる）なので、どの窓で拾えるのかは**この計器では言えない**。
// 順 24（`fileOpLateCheckFar`）が 2 度目の照会を足したので、**これからは
// 言える** —— ただし 23 節の数字は打ち切られた計器で測ったものである。
var fileOpRetryWindow = 2500 * time.Millisecond

// fileOpLateCheckFar は、**2 度目**の照会までの時間（外れを起点）。
//
// ★★**なぜ 2 度目が要るのか。** `fileActorLateCheck`（3 秒）の 1 度だけの
// 照会は**打ち切り**である。`recorded_later=false` は「3 秒の照会の時点で
// 該当の控えが無かった」であって、**「来ない」ではない** —— 3.1 秒で来たものと
// 永久に来ないものが同じ箱に入る。23-4 でこれを「来ない分」と断定して
// 間違えた（#1838 のレビュー）。
//
// 23 節の実測では、窓 2.5 秒でも **2.75% が外れたまま**で、単純に当てた
// 予想 0.4% の**約 7 倍**だった。その差が「もっと遅れて来ている分」なのか
// 「本当に来ない分」なのかは、**打ち切られた計器では原理的に言えない**。
// だから計器を延ばす（挙動は変えない。送信はこれまでどおり
// `fileOpRetryWindow` で打ち切る）。
//
// ★**30 秒にした。** ETW の realtime セッションは `FlushTimer = 1 秒` なので、
// 30 秒の遅れは異常である —— つまり **30 秒で何も出なければ「来ない」が
// 初めて主張できる**。短すぎると打ち切りが打ち切りのまま残り、長すぎると
// 下の取り違えが増える。
//
// ★★**この計器が区別できないこと 2 つ。読む前に必ず。**
//
//  1. **同じパスへの「次の操作」を、遅れて来た配送と取り違える。** 照会は
//     鍵で引くだけなので、外れたあと 20 秒後に同じパスが**もう一度**削除され
//     れば、その控えを「20 秒遅れて来た」と読む。**lag_ms を見て判断すること**
//     —— 3 秒（近い照会）のすぐ上なら配送の遅れ、30 秒に近いなら次の操作を
//     疑う。棚は作り直されるパス（ログの回転・一時ファイル）でこれを踏む。
//  2. ★★**棚から消えたものを「来なかった」と読み得る。** `fileOps` に定期的な
//     掃除は無いが、**上限（`fileOpMax` = 8192）に達すると 2 つの経路で消える**:
//     `fileActorTTL`（5 秒）より古い控えのまとめ掃除と、それでも足りないときの
//     最古の押し出し。**前者は長らく数えていなかった**ので、外れの 4 秒後に
//     届いた控えが 10 秒の満杯で消えても `op_evicted` は 0 のままだった
//     （#1845 のレビュー。`fileOpTTLSwept` を足した）。だから遠い行は
//     **この標本の窓のあいだの差分**を 2 つ（`evicted_since_miss` /
//     `ttl_swept_since_miss`）同じ行に載せる。**どちらかが非ゼロなら、
//     `false` は「来ない」ではなく判定不能**である。
//     ★**累計では判定できない** —— 動き続けた端末では遠い昔の 1 件で永久に
//     非ゼロになり、「読めない」と言い続ける。差分の 0 だけが証明になる。
//     ★**基準値は外れの時点で取る**（`noteFileOpMiss` の注記）。照会の中で
//     取ると、そこまでの消失が基準値に入って差分から消える。
//     ★★**差分 0 が証明するのは「押し出しと掃除では消えていない」まで。**
//     `takeFileOpNow` は引き当てた控えを**棚から取り除く**ので、外れたあと
//     同じパスへ次の操作が来れば、遅れて届いた控えはそれに引かれて消える
//     （`op_matched` / `op_expired` に出るが、どちらも全端末ぶんの累計なので
//     標本ごとの判定には粗すぎる）。**`lag_ms` と鍵を見て判断すること** ——
//     注記 1 と同じ事象の、逆向きの現れである。
//
// 費用: 標本は間引かれている（床 1 秒）ので、生きているタイマーは常に
// **30 本以下**。閉包が抱えるのは鍵の文字列 1 本。
var fileOpLateCheckFar = 30 * time.Second

// ─── 外れた鍵に、あとから控えが「入ったか」を数える（25-9-3 の A/B） ───────
//
// ★★**順 22（控えに出どころのイベント番号を持たせる）では A と B を分けられない。**
// 25-8-b の 2 つの仮説は
//
//	A 書き手のイベントがそもそも無い（控えは一度も作られない）
//	B 控えは来たが、同じパスへの次の操作が takeFileOpNow で先に引いた
//
// で、**どちらも「遠い照会の瞬間に棚が空」という同じ姿**になる。出どころは
// **棚に入った控えにしか書けない**ので、B で既に引かれたものには読む対象が
// 存在しない。**「どのイベント由来か」ではなく「入ったのか」を数える必要が
// ある。**
//
// だから外れの標本ごとに鍵を見張り、`recordFileOp` が**その鍵へ控えを入れた
// 回数**を数える。遠い照会がそれを同じ行に載せると、初めて分かれる:
//
//	puts_since_miss=0  かつ far=false  → 控えは一度も入らなかった（A）
//	puts_since_miss>0  かつ far=false  → 入ったが消えた（B。引かれた・押し出された）
//
// ★**`puts_watched=false` の行は 0 ではなく判定不能**である（下記の 2 つの
// 理由で見張れなかった場合）。**0 と「見ていない」を同じ値にしない** ——
// それが `issue` 側で何度も踏んだ「0 件の 3 つの形」である。
//
// 費用: 見張るのは**生きている遠い照会の鍵だけ**（標本は床 1 秒で間引かれて
// いるので 30 本以下。`fileOpLateCheckFar` の注記）。`recordFileOp` が増える
// のはマップ 1 回の参照で、**錠は既に握っている**。
// **挙動は変えていない。** 数えるところだけ足した。
const fileOpWatchMax = 256

// opWatch は 1 つの見張り。
//
// ★★**持ち主（`id`）を持たせるのは、取れなかった標本に外させないため。**
// 持ち主が無いと次の順序で計器が嘘をつく（#1990 のレビューで指摘された）:
//
//	A が鍵 K の見張りを取り、控えが 1 件入る（puts=1）
//	B は同じ K で**取れない**のに、近い当たりで見張りを外し、A の数字を消す
//	C が空いた K を取り直す（puts=0）
//	A の遠い照会が **C の数字**を読み、puts_watched=true / puts=0 と報告する
//
// つまり**入ったのに「入らなかった（A）」と出る** —— この計器が分けようと
// している当の 2 つを取り違える。だから `takeOpKeyPuts` は
// **持ち主が一致しなければ消さず、false を返す**。
type opWatch struct {
	id   uint64
	puts uint64
}

// 見張りの通し番号。0 は「持ち主なし」に使うので 1 から配る。
var fileOpWatchSeq atomic.Uint64

var (
	fileOpMu sync.Mutex
	fileOps  = map[fileOpKey]fileActorEntry{}
	// fileOpOrder は fileOps に入れた順（shelf_order.go。作成の棚と同じ理由）。
	fileOpOrder shelfOrder[fileOpKey]

	// 外れた鍵 → 見張りの持ち主と、その後に控えが入った回数。
	// **`fileOpMu` が守る。**
	fileOpWatch = map[fileOpKey]opWatch{}

	// 外れを鍵ごとに数える（25-9-2）。**`fileOpMu` が守る。**
	//
	// ★**標本では残差の内訳を出せない。** 標本は 2 つの門で間引かれている
	// （25-7-a）ので、鍵の分布を数えても母集団の分布にはならない。だから
	// **間引く前のここで**数える。
	//
	// ★**上限に達したあとの新しい鍵は `other` に入る。** つまりこの表は
	// 「上位 64 件」ではなく**「最初に現れた 64 件」**である。くり返し現れる
	// 鍵（`sru.log` のような常習犯）は早いうちに入るので目的は果たすが、
	// **表に無いことを「少ない」と読まないこと。**
	fileOpMissByKey      = map[string]uint64{}
	fileOpMissKeysOther  uint64
	fileOpMissKeysMaxLen = 64

	// ★★**期限切れ側の内訳。** 残差は 2 つの経路から来るのに、最初は
	// `op_missed` 側しか数えていなかった（`noteOpExpiredKey` の注記。実測では
	// **期限切れが残差の 64%** で、大きい側が見えていなかった）。
	fileOpExpiredByKey     = map[string]uint64{}
	fileOpExpiredKeysOther uint64

	fileOpRecorded atomic.Uint64 // ETW から控えた
	fileOpMatched  atomic.Uint64 // 引き当てた
	fileOpMissed   atomic.Uint64 // 待っても見つからなかった
	fileOpEvicted  atomic.Uint64 // 満杯で最古を押し出した

	// ★★**満杯のときの期限切れの掃除で消した件数。黙っていた。**
	//
	// `recordFileOp` は上限に達したとき、まず `fileActorTTL`（5 秒）より古い
	// 控えを**まとめて消す**。この掃除は `fileOpEvicted` を増やさないので、
	// 外からは**一切見えなかった**（`fileOpSkipped` / `fileOpExpired` と
	// まったく同じ型の抜け。無言の削除は会計から消える）。
	//
	// ★**これが順 24 の計器を嘘にする。** 遠い照会（30 秒）は「棚に無い」を
	// 「来なかった」と読む。ところが外れの 4 秒後に届いた控えは、10 秒の時点で
	// 誰かが棚を満杯にすれば**この掃除で消える**（齢 6 秒 > TTL 5 秒）。
	// すると 30 秒後の照会は `recorded_later_far=false` を、しかも
	// **`op_evicted` は 0 のまま**返す —— 遅れて来たものを「来ない」に
	// 数え替えてしまう。#1845 のレビューで指摘された。
	//
	// **振る舞いは変えていない。** 数えるところだけ足した。
	fileOpTTLSwept atomic.Uint64

	// ★**監視ルート外なので控えなかった。** 作成側の `fileActorSkipped` に
	// 対応するもので、**長らく無かった**（`recordFileOp` は黙って return して
	// いた）。
	//
	// これが無いと、外れを 2 つの場合に分けられない:
	//
	//   - 控えがそもそも棚に入らなかった（ルート外で捨てた）
	//   - 入ったが、引かれる前に誰かが引いた／押し出された
	//
	// どちらも外から見える姿は同じ「`op_missed` が増えた」である。
	// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の 17 節で
	// 実際にここで行き止まった —— イベント 26 が実行主体つきで、しかも外れの
	// **1.000 秒前**に届いていることまでは実機で見えたのに、棚に入ったのかを
	// 言う数字が無かった。
	//
	// **振る舞いは変えていない。** 数えるところだけ足した（`fileOpExpired` と
	// 同じ型の修正）。
	fileOpSkipped atomic.Uint64

	// ★**控えはあったが期限切れだった。** 作成側の `fileActorExpired` に
	// 対応するもので、**長らく存在しなかった**。
	//
	// `takeFileOpNow` は期限切れを `ok=true`（＝引けた扱い）で返しながら、
	// どのカウンタも増やしていなかった。そのため
	// **`fileOpMatched + fileOpMissed` が RDCW の削除・名前変更の件数に
	// 一致せず**、差がそのまま「見えない期限切れ」として消えていた。
	// 付与率 41%（削除・2026-10-13 実測）の内訳を実績行から引き算で出せない
	// 理由がこれで、外から見ると「天井で引けないのか、待ちが短いのか」を
	// 区別できなかった。
	//
	// **振る舞いは変えていない**（期限切れは従来どおり主体なしで送る）。
	// 数えるところだけ足した。読み方は
	// `docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の 7 節。
	fileOpExpired atomic.Uint64

	// 期限切れ**までの遅れ**を数える（25-13-5）。
	//
	// ★**`op_expired` は「引き当てが来なかった」ではない。** `takeFileOpNow` は
	// 控えが**見つかったとき**だけここを足すので、引き当ては来ている ——
	// `fileActorTTL`（5 秒）より後に。引き当てが一度も来ない控えは掃除で
	// `fileOpTTLSwept` に入り、`op_expired` にはならない。
	//
	// **だから残っている問いは「なぜ 5 秒より遅れたのか」である。** 25-13 では
	// 「使い捨ての一意なパスだから次の操作が来ない」と書いたが、**観察（鍵が
	// 各 1 件）から機構を推したもので、コードと合っていなかった**（レビューで
	// 直した）。遅れの分布が無いままでは、ETW の遅配なのか、引き当て側が
	// 遅れて呼ぶのか、鍵の作り方で別の操作に当たっているのかを分けられない。
	//
	// ★**刻みは TTL の上から始める**（5 秒以下はここに来ない）。
	fileOpExpiredLag5to10  atomic.Uint64 // 5s <  lag <= 10s
	fileOpExpiredLag10to30 atomic.Uint64 // 10s < lag <= 30s
	fileOpExpiredLag30plus atomic.Uint64 // 30s < lag
	fileOpExpiredLagMaxMs  atomic.Uint64 // 観測した最大（ms）
)

// residualKeyLines は残差の内訳の行に出す 2 つの表を作る。
//
// ★**上限をここ 1 か所に置く。** 発する側が小さい数を渡せる作りだと、
// **`other=0` を「全件表示」と読む誤りが戻ってくる**（25-13-5 で踏んだ）——
// `other` は**表（`fileOpMissKeysMaxLen`）から溢れた数**であって、**出力から
// 外れた行は数えない**。2 つの上限を同じにすれば `other=0` が本当に全件を意味する。
//
// 検査（`TestTheResidualLineCarriesEveryKeyNotJustTheTopFew`）はこの関数に
// 当たる。`topOpMissKeys(8)` を測る検査では、**発する側が 8 を渡したままでも
// 通ってしまう**（守りたいのは呼び出し側の選択なので、そこを関数にした）。
func residualKeyLines() (missTop []string, missOther uint64, missDistinct int,
	expTop []string, expOther uint64, expDistinct int) {
	missTop, missOther, missDistinct = topOpMissKeys(fileOpMissKeysMaxLen)
	expTop, expOther, expDistinct = topOpExpiredKeys(fileOpMissKeysMaxLen)
	return
}

// noteOpExpiredLag は期限切れと判定した引き当ての遅れを刻みに入れ、最大を更新する。
//
// ★**平均を持たない。** 1 件の 10 分と 100 件の 6 秒が同じ平均になるので、
// 「なぜ遅れたのか」を分けるのに使えない（台帳 P4-32 と同じ型 —— 代表値 1 つでは
// 判断が入れ替わる）。刻みと最大なら、どちらの形かが読む側で分かる。
func noteOpExpiredLag(lag time.Duration) {
	switch {
	case lag <= 10*time.Second:
		fileOpExpiredLag5to10.Add(1)
	case lag <= 30*time.Second:
		fileOpExpiredLag10to30.Add(1)
	default:
		fileOpExpiredLag30plus.Add(1)
	}
	ms := uint64(lag / time.Millisecond)
	for {
		cur := fileOpExpiredLagMaxMs.Load()
		if ms <= cur || fileOpExpiredLagMaxMs.CompareAndSwap(cur, ms) {
			return
		}
	}
}

// recordFileOp は ETW が見た削除・名前変更の実行主体を控える。
//
// keepExisting が真なら、同じ鍵に既に控えがあるときは**上書きしない**。
//
// ★**これは `NameDelete`(11) のためにある。** 同じパスに 26（DeletePath）と
// 11 の両方が来ることがあり、実測では **11 が 26 の約 285ms 後**に届く
// （`docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の 12-2、
// 生の XML つき）。そして**純粋な削除では 11 の実行主体が System(pid 4)**
// （21 観察中 19）。無条件に上書きすると、**本人を運んできた 26 を pid 4 の
// 11 が潰す**。だから 11 は「鍵が空のときだけ埋める」。
//
// 26 / 27 の側はこれまでどおり上書きする（同じパスが作り直されて消えた、
// という普通の経過で、新しい方が正しい）。
func recordFileOp(kind fileOpKind, ntPath string, pid uint32, keepExisting bool) {
	// ファイル監視を切った構成では控えない（recordFileActor と同じ。誰も
	// 引き当てないうえ、ルート未設定は「全部控える」に倒れる）。
	if pid == 0 || ntPath == "" || fileActorDisabled.Load() {
		return
	}
	key := strings.ToLower(ntPath)

	// 監視ルートの外は控えない（作成と同じ判定・同じ錠）。
	fileActorMu.Lock()
	under := underWatchedRoot(key)
	fileActorMu.Unlock()
	if !under {
		fileOpSkipped.Add(1)
		return
	}

	fileOpMu.Lock()
	defer fileOpMu.Unlock()
	now := time.Now() // 錠の中で取る（列の順＝時刻の順。shelf_order.go）
	// 鍵が埋まっているなら、11 は黙って引き下がる。**期限切れでも引き下がる** ——
	// 期限切れの控えは `takeFileOpNow` が「引けた（主体なし）」として数える約束で、
	// そこへ pid 4 を書き足すと、会計の上では引けたものが**誤った主体つき**に
	// 変わってしまう。
	if keepExisting {
		if _, exists := fileOps[fileOpKey{kind: kind, path: key}]; exists {
			return
		}
	}
	_, overwrite := fileOps[fileOpKey{kind: kind, path: key}]
	if !overwrite && len(fileOps) >= fileOpMax {
		// ★**走査しない**（作成の棚と同じ。shelf_order.go の注記）。
		sweepExpiredFileOpsLocked(now)
		if len(fileOps) >= fileOpMax {
			if k, ok := oldestFileOpLocked(); ok {
				delete(fileOps, k)
				fileOpEvicted.Add(1)
			}
		}
	}
	kk := fileOpKey{kind: kind, path: key}
	fileOps[kk] = fileActorEntry{pid: pid, at: now, seq: fileOpOrder.push(kk)}
	fileOpOrder.compact(fileOpMax, fileOpLive)
	fileOpRecorded.Add(1)
	// ★**見張っている鍵なら、入った回数を数える。** これが 25-9-3 の A と B を
	// 分ける唯一の数字である（上の注記）。**錠は既に握っている**ので費用は
	// マップ 1 回。見張っていない鍵では何も起きない。
	if w, watched := fileOpWatch[kk]; watched {
		w.puts++
		fileOpWatch[kk] = w
	}
}

// fileOpLive は列の項目がまだ棚の控えを指しているか。fileOpMu を握って呼ぶ。
func fileOpLive(k fileOpKey, seq uint64) bool {
	e, ok := fileOps[k]
	return ok && e.seq == seq
}

// sweepExpiredFileOpsLocked は期限切れの控えを前から外して数える。
// fileOpMu を握って呼ぶ。
func sweepExpiredFileOpsLocked(now time.Time) {
	for {
		k, ok := fileOpOrder.oldest(fileOpLive)
		if !ok || now.Sub(fileOps[k].at) <= fileActorTTL {
			break
		}
		delete(fileOps, k)
		fileOpOrder.dropHead()
		// ★**数える。** 黙って消すと、順 24 の遠い照会が
		// 「来なかった」と読む（`fileOpTTLSwept` の注記）。
		fileOpTTLSwept.Add(1)
	}
	if fileOpOrder.len() == 0 && len(fileOps) >= fileOpMax {
		// 列を通っていない控え（試験が直に書いたもの）だけのとき。
		for k, v := range fileOps {
			if now.Sub(v.at) > fileActorTTL {
				delete(fileOps, k)
				fileOpTTLSwept.Add(1)
			}
		}
	}
}

// oldestFileOpLocked は最古の控えの鍵を返して列から外す。fileOpMu を握って呼ぶ。
func oldestFileOpLocked() (fileOpKey, bool) {
	if k, ok := fileOpOrder.oldest(fileOpLive); ok {
		fileOpOrder.dropHead()
		return k, true
	}
	var oldestKey fileOpKey
	var oldestAt time.Time
	found := false
	for k, v := range fileOps {
		if !found || v.at.Before(oldestAt) {
			oldestKey, oldestAt, found = k, v.at, true
		}
	}
	return oldestKey, found
}

// watchOpKeyPuts は鍵を見張り始め、**持ち主の番号**を返す。既に見張っている
// 鍵と、上限に達したときは **ok=false** —— 呼ぶ側はそれを「0 件」ではなく
// **判定不能**として出す。
//
// 同じ鍵の外れが重なったときに false を返すのは、**先の見張りの数字を後の
// 外れの答えとして読ませない**ため（起点の違う量を 1 つの系列に混ぜない）。
func watchOpKeyPuts(k fileOpKey) (id uint64, ok bool) {
	fileOpMu.Lock()
	defer fileOpMu.Unlock()
	if _, exists := fileOpWatch[k]; exists {
		return 0, false
	}
	if len(fileOpWatch) >= fileOpWatchMax {
		return 0, false
	}
	id = fileOpWatchSeq.Add(1)
	fileOpWatch[k] = opWatch{id: id}
	return id, true
}

// takeOpKeyPuts は**自分が取った**見張りを終えて、入った回数を返す。
//
// ★★**持ち主が違えば消さない。** 取れなかった標本が他人の見張りを外すと、
// 計器が入った控えを「入らなかった」と報告しうる（`opWatch` の注記）。
//
// ★**取れた標本は必ず呼ぶこと** —— 近い照会で見えた標本でも外さないと、
// 上限まで溜まって以後の標本が判定不能になる。
func takeOpKeyPuts(k fileOpKey, id uint64) (uint64, bool) {
	if id == 0 {
		return 0, false
	}
	fileOpMu.Lock()
	defer fileOpMu.Unlock()
	w, ok := fileOpWatch[k]
	if !ok || w.id != id {
		return 0, false
	}
	delete(fileOpWatch, k)
	return w.puts, true
}

// noteOpMissKey は外れを鍵ごとに数える（間引く前。上の注記）。
func noteOpMissKey(key string) {
	fileOpMu.Lock()
	defer fileOpMu.Unlock()
	countKeyLocked(fileOpMissByKey, key, &fileOpMissKeysOther)
}

// noteOpExpiredKey は**期限切れ**を鍵ごとに数える。
//
// ★★**残差は 2 つの経路から来るのに、数えていたのは片方だけだった。**
// `noteFileOpMiss` を通るのは「待ち切って見つからなかった」分（`op_missed`）
// で、**控えはあったが期限切れだった分（`op_expired`）は `takeFileOpNow` の
// 別経路**にある。実測 (2026-11-19、ENDPOINT-01、1.4.47 で 4 時間 30 分):
//
//	残差 52 件 = op_missed 19（36%）＋ op_expired 33（64%）
//	               ↑内訳あり          ↑内訳が無かった
//
// つまり**内訳は残差の 36% しか見ていなかった**。25-9-2 の問い
// （`sru.log` を除いた残差）に答えるには、**大きい側が見えていなかった**。
// `fileOpExpired` 自身のコメントが戒めている「会計から黙って消える経路」と
// 同じ型を、その計器を足した当人が踏んだ形である。
//
// **挙動は変えていない。** 数えるところだけ足した。
func noteOpExpiredKey(key string) {
	fileOpMu.Lock()
	defer fileOpMu.Unlock()
	countKeyLocked(fileOpExpiredByKey, key, &fileOpExpiredKeysOther)
}

// countKeyLocked は上限付きで 1 件数える。**`fileOpMu` を握って呼ぶこと。**
// 上限に達したあとの新しい鍵は `other` に入る（表は「最初に現れた N 件」）。
func countKeyLocked(tbl map[string]uint64, key string, other *uint64) {
	if _, ok := tbl[key]; ok {
		tbl[key]++
		return
	}
	if len(tbl) >= fileOpMissKeysMaxLen {
		*other++
		return
	}
	tbl[key] = 1
}

// topOpExpiredKeys は期限切れの多い鍵を上位 n 件返す（`topOpMissKeys` と同じ形）。
func topOpExpiredKeys(n int) (top []string, other uint64, distinct int) {
	return topKeys(fileOpExpiredByKey, &fileOpExpiredKeysOther, n)
}

// topOpMissKeys は外れの多い鍵を上位 n 件返す（`<件数> <鍵>` の形）。
// other は表に入れなかった鍵の合計、distinct は表に載っている鍵の数。
func topOpMissKeys(n int) (top []string, other uint64, distinct int) {
	return topKeys(fileOpMissByKey, &fileOpMissKeysOther, n)
}

func topKeys(tbl map[string]uint64, otherp *uint64, n int) (top []string, other uint64, distinct int) {
	fileOpMu.Lock()
	keys := make([]string, 0, len(tbl))
	counts := make(map[string]uint64, len(tbl))
	for k, v := range tbl {
		keys = append(keys, k)
		counts[k] = v
	}
	other = *otherp
	fileOpMu.Unlock()

	distinct = len(keys)
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		// 件数が同じなら鍵の順。**走行ごとに並びが変わると差分が読めない。**
		return keys[i] < keys[j]
	})
	if n > len(keys) {
		n = len(keys)
	}
	for _, k := range keys[:n] {
		top = append(top, fmt.Sprintf("%d %s", counts[k], k))
	}
	return top, other, distinct
}

// takeFileOpNow は dosPath の kind の控えを 1 回だけ引く。**外れを記録しない**
// （待ち行列が期限まで待ってから数える）。控えがあって期限切れなら ok=true。
func takeFileOpNow(kind fileOpKind, dosPath string) (name string, pid uint32, ok bool) {
	if dosPath == "" {
		return "", 0, false
	}
	key := fileOpKey{kind: kind, path: lookupKeyFor(dosPath)}
	fileOpMu.Lock()
	entry, found := fileOps[key]
	if found {
		delete(fileOps, key)
	}
	fileOpMu.Unlock()
	if !found {
		return "", 0, false
	}
	if lag := time.Since(entry.at); lag > fileActorTTL {
		// **引き直しても若返らないので ok=true で返す**（作成側の
		// `resolveFileActor` と同じ約束）。ただし**数える** —— ここが
		// 無言だったせいで、期限切れが会計から消えていた（上のコメント）。
		fileOpExpired.Add(1)
		// ★**鍵も数える。** 期限切れは残差の大きい側なのに、内訳が無かった
		// （`noteOpExpiredKey` の注記）。**ここは `op_expired` と 1 対 1** ——
		// 引き当ては控えを棚から取り除いてから判定するので、同じ控えで
		// 2 度通らない。
		noteOpExpiredKey(key.path)
		// ★**遅れも数える。** 鍵だけでは「遅れた理由」に手が付かない（25-13-5）。
		noteOpExpiredLag(lag)
		return "", 0, true
	}
	fileOpMatched.Add(1)
	// 名前が引けなくても PID は返す（削除した直後に終わるプロセスはある）。
	// dns_collector / network_collector と同じく、引けたときだけ名前を入れる。
	if n, err := usernameForPID(entry.pid); err == nil {
		name = n
	}
	return name, entry.pid, true
}

// ─── 外れの標本 ──────────────────────────────────────────────────────────

// noteFileOpMiss は削除・名前変更の外れを 1 件記録し、間引いて標本を出す。
//
// ★**作成側にはこれがあったのに、op 側には件数しか無かった。**
//
// 作成の競合（RDCW の通知が ETW の CREATE より中央値 619ms 先に届く）を
// 突き止めたのは、まさにこの標本の「外した鍵があとから控えられたか」だった
// （#1258 → #1285）。op 側は `fileOpMissed.Add(1)` だけで鍵も残らないので、
// 外れが
//
//   - **原理的に引けないもの**（別ルートへの移動元の削除・変更前の名前・
//     ごみ箱への移動。`docs/results/live-20261008-windows-file-actor-shelf-overflow.md`
//     の 7 節の D1 / D2 / R1）なのか
//   - **待ちが短いだけ**（`fileOpRetryWindow`。この計器が出した `lag_ms` の
//     分布で 19 節が窓を決め、順 25 で 1 秒 → 2.5 秒にした）なのか
//
// を外から区別できなかった。`recorded_later=true` が出れば後者である。
//
// 全部は出さない（大量削除では毎秒数百件になりうる）。**時間と件数の 2 つの門**
// で間引く（`shouldSampleOpMissAt` の上の注記）。**最初の外れは必ず出す。**
func noteFileOpMiss(kind fileOpKind, key, dosPath string) {
	total := fileOpMissed.Add(1)
	// ★**間引く前に数える。** 標本の分布は母集団の分布ではない（25-7-a）ので、
	// 残差の内訳はここでしか採れない（`fileOpMissByKey` の注記）。
	noteOpMissKey(key)
	gate, sinceLast := shouldSampleOpMissAt(time.Now(), total)
	if gate == opMissGateNone {
		return
	}
	fileOpMu.Lock()
	held := len(fileOps)
	fileOpMu.Unlock()

	slog.Info("削除・名前変更の実行主体を引き当てられませんでした（標本）",
		"op", kind.String(),
		"lookup_key", key, // 引いた鍵（DOS→NT 変換後・小文字）
		"dos_path", dosPath, // 変換前
		// DOS→NT 変換が効いたか。効いていなければ鍵は DOS のままで、
		// NT パスで控えた棚とは決して一致しない（作成側で踏んだ落とし穴）。
		"nt_converted", strings.HasPrefix(key, `\device\`),
		"held", held, // いま控えている件数（0 でも出す）
		// この標本が外れの何件目か。連続する標本の差が、その間の外れの件数。
		"missed_total", total,
		// どちらの門で開いたか（first / time / count）と、前の標本からの経過。
		//
		// ★**「件数の門＝バースト」ではない。** 件数の門は**累計**が 50 件に
		// 達したら開くので、定常の外れが 1 分に 50 件を超える端末では、
		// バーストが無くても 50 件ごとに開く。逆に、50 件に届かない小さな
		// バーストのあとは時間の門で開き、差は 50 を超えうる。**差だけでは
		// 門もバーストも決まらない**（以前はそう読んでいた）。
		//
		// バーストかどうかは**レート**（差 / since_last_ms）で見る。時間の門の
		// 標本が定常のレートを与え、それを大きく上回る区間がバースト。
		"gate", gate,
		"since_last_ms", sinceLast.Milliseconds(),
	)
	// **挙動は変えない。** あとから控えが来たかを見るだけで、引き当て直さない。
	missAt := time.Now()
	// ★★**棚から消えた件数の基準は、外れの時点で取る。** 遠い照会の中や近い
	// 照会の中で取ると、**そこまでの消失が基準値に含まれてしまい、差分から
	// 消える**。外れの 0.1 秒後に届いた控えがバースト中の押し出しで 2 秒後に
	// 消えると、近い照会（3 秒）は false、基準値はその押し出しを含むので
	// 差分 0 —— 読み取りは `INCONCLUSIVE` ではなく **`still absent`（来ない）に
	// 数える**。到着を「来なかった」に数え替える経路であり、この計器が
	// 存在する理由そのものを壊す（#1845 のレビュー 2 件目で指摘された）。
	//
	// ★**標本は間引かれている**（床 1 秒）ので、外れごとに 2 回の atomic
	// ロードが増えるだけ。
	evictedAtMiss := fileOpEvicted.Load()
	sweptAtMiss := fileOpTTLSwept.Load()
	// ★★**見張りも外れの時点で始める。** 遠い照会の中で始めたら、外れから
	// そこまでに入った控え（＝まさに B の経路）を数え落とす。基準値と同じ理由。
	watchKey := fileOpKey{kind: kind, path: key}
	watchID, watched := watchOpKeyPuts(watchKey)
	time.AfterFunc(fileActorLateCheck, func() {
		later, lag := recordedAfterOp(kind, key, missAt)
		// ★★**この行は 1 バイトも変えないこと。** 17〜23 節のすべての数字が
		// この書式で測られていて、`scripts/etw-cost-read-attribution.ps1` が
		// これを読む。延ばした照会は**別の行**として下に出す —— 同じ行に
		// 混ぜると、起点の違う量が 1 つの系列に見える。
		slog.Info("引き当てを外した削除・名前変更が、あとから控えられたか（標本）",
			"op", kind.String(),
			"lookup_key", key,
			// true なら ETW が遅れて来た＝待ちを延ばせば取れる（穴 3）。
			// false なら**この照会までに**来なかった。**「来ない」ではない**
			// （打ち切り。だから下の遠い照会がある）。
			"recorded_later", later,
			"lag_ms", lag.Milliseconds(),
			"waited_ms", fileActorLateCheck.Milliseconds(),
		)
		if later {
			// 近い照会で見えたなら、遠い照会に足す情報は無い。
			// ★**見張りは必ず外す。** 残すと上限 256 まで溜まり、以後の標本が
			// 全部「判定不能」になる（`takeOpKeyPuts` の注記）。
			// ★★**取れていないときは呼ばない。** 他人の見張りを外す経路になる
			// （`opWatch` の注記。#1990 のレビュー）。
			if watched {
				takeOpKeyPuts(watchKey, watchID)
			}
			return
		}
		// ★**近い照会が外したものだけ**を、もう一度見る。こうすると遠い行は
		// 1 行ごとに意味を持つ（「3 秒では見えず、30 秒では見えた」＝
		// 19-3・23-4 が打ち切っていた裾そのもの）。
		//
		// 基準値は**外れの時点**で取ってある（上の注記）。ここで取ると、外れ
		// から近い照会までの消失が基準値に含まれて差分から消える。
		time.AfterFunc(fileOpLateCheckFar-fileActorLateCheck, func() {
			farLater, farLag := recordedAfterOp(kind, key, missAt)
			evicted := fileOpEvicted.Load() - evictedAtMiss
			swept := fileOpTTLSwept.Load() - sweptAtMiss
			puts, stillWatched := takeOpKeyPuts(watchKey, watchID)
			// 見張れていなければ件数は意味を持たない（0 と「見ていない」を
			// 同じ値にしない）。`watched` は登録できたか、`stillWatched` は
			// この窓のあいだ見張りが生きていたか。
			if !watched || !stillWatched {
				puts = 0
			}
			slog.Info("外した削除・名前変更を、もっと待ってから見たか（標本・順 24）",
				"op", kind.String(),
				"lookup_key", key,
				// true なら「3 秒では見えなかったが、来ていた」＝打ち切りの裾。
				// false は**下の 2 つがどちらも 0 のときだけ**「来ない」と
				// 読める（`fileOpLateCheckFar` の注記 2）。
				"recorded_later_far", farLater,
				// ★**次の操作との取り違えはここで見分ける。** 近い照会の
				// すぐ上なら配送の遅れ、遠い期限に近いなら同じパスへの次の
				// 操作を疑う（注記 1）。
				"lag_ms", farLag.Milliseconds(),
				"waited_ms", fileOpLateCheckFar.Milliseconds(),
				"near_waited_ms", fileActorLateCheck.Milliseconds(),
				// この行を「来なかった」と読んでよいかの判定材料を同じ行に
				// 置く。**別の行を突き合わせないと読めない計器にしない。**
				//
				// どちらも**この標本の窓のあいだの差分**。非ゼロなら、
				// 遅れて届いた控えが消されていた**かもしれない**ので、
				// `false` は「来ない」ではなく**判定不能**である。
				"evicted_since_miss", evicted,
				// ★満杯のときの期限切れの掃除。**これが黙っていた**ので、
				// 遅れて来た控えが `op_evicted` を増やさずに消え得た（#1845）。
				"ttl_swept_since_miss", swept,
				// ★★**25-9-3 の A と B を分ける 2 つ。** 外れたあとに、この鍵へ
				// 控えが**入ったか**。
				//
				//	puts_watched=false            → 判定不能（見張れなかった）
				//	puts_watched=true  puts=0     → 一度も入らなかった（A）
				//	puts_watched=true  puts>0     → 入ったが消えた（B）
				//
				// ★**`puts_watched=false` を 0 と読まないこと。** 同じ鍵の外れが
				// 重なったときと、見張りが上限 256 に達したときに起きる。
				"puts_watched", watched && stillWatched,
				"puts_since_miss", puts,
			)
		})
	})
}

// 標本を出す門は**時間と件数の 2 つ**。どちらかが開けば出す。
//
// ★★**時間だけで間引くと、バーストを構造的に落とす。**
//
// 実測 (2026-10-15, ENDPOINT-01, 約 5 時間): 外れは平均 4.2 件/分あったのに、
// 標本 324 件は**61.5 秒間隔で毎回同じもの**（SSM Agent が毎分 1 つ作って消す
// `surveyor-NNNNN` の削除）に当たっていた。1 分の門が開いた直後に来る外れが
// その定常の 1 件だったからで、**バースト側の内訳は 1 件も標本に入らなかった**。
//
// 作成側は逆の失敗（件数で間引いて、外れが少ない環境では節目が来ず沈黙した）
// を踏んで件数→時間に移した（`fileActorMissSampleEvery`）。
// **正解はどちらか一方ではなく両方だった。**
//
//   - 時間の門（1 分）… 定常を必ず 1 件拾う。外れが少ない環境でも沈黙しない
//   - 件数の門（50 件）… バーストを必ず拾う。ただし**バースト専用ではない**:
//     定常が 1 分に 50 件を超える端末では定常でも開く（標本の `gate` の注記）
//   - 床（1 秒）……… バーストで件数の門が開き続けても、毎秒 1 行に抑える
//     （毎秒数百件の外れで 1 件ごとに出すとログが埋まる）
const (
	fileOpMissSampleEvery  = time.Minute
	fileOpMissSampleEveryN = 50
	fileOpMissSampleFloor  = time.Second
)

// 最後に標本を出した時刻と、そのときの外れの累計。
//
// **2 つを揃えて更新する必要があるので、atomic ではなく錠で守る。**
// 作成側（`lastMissSampleAt`）は値が 1 つなので CAS で足りていた。
// 呼ぶのは RDCW の通知ループと待ち行列のワーカーで、どちらも `fileOpMu` は
// 握っていない（それとは別の錠にしてある。棚の操作を標本のために待たせない）。
var (
	opMissSampleMu        sync.Mutex
	lastOpMissSampleAt    time.Time
	lastOpMissSampleTotal uint64
)

// 標本を開いた門。ログの `gate` にそのまま出る（集計スクリプトが読む）。
const (
	opMissGateNone  = ""      // 出さない
	opMissGateFirst = "first" // 起動後の最初の外れ
	opMissGateTime  = "time"  // 時間の門（両方開いたときもこちら）
	opMissGateCount = "count" // 件数の門だけが開いた
)

// shouldSampleOpMissAt は now の外れ（累計 total 件目）を標本にするかと、
// 開いた門・前の標本からの経過を返す。出さないときは opMissGateNone。
//
// **最初の外れは必ず出す**（起動直後の 1 件が消えないように）。
func shouldSampleOpMissAt(now time.Time, total uint64) (gate string, sinceLast time.Duration) {
	opMissSampleMu.Lock()
	defer opMissSampleMu.Unlock()

	if lastOpMissSampleAt.IsZero() {
		lastOpMissSampleAt, lastOpMissSampleTotal = now, total
		return opMissGateFirst, 0
	}
	// ★ 呼び手は 2 つ（RDCW の通知ループと deferrer のワーカー）で、`total` は
	// **この錠の外**で採番している。先に採番した側が後から錠を取ることがあり、
	// そのとき `total - lastOpMissSampleTotal` は uint64 で下位桁あふれして
	// 巨大な値になる。`since >= 50` が無条件に成り立ち、**バーストでもないのに
	// `gate="count"` の標本が出て、`missed_total` が巻き戻る**。
	// 計測器が嘘をつく経路なので、順序が逆のものは数えずに捨てる。
	if total <= lastOpMissSampleTotal {
		return opMissGateNone, 0
	}
	elapsed := now.Sub(lastOpMissSampleAt)
	since := total - lastOpMissSampleTotal

	byTime := elapsed >= fileOpMissSampleEvery
	byCount := since >= fileOpMissSampleEveryN && elapsed >= fileOpMissSampleFloor
	switch {
	case byTime:
		gate = opMissGateTime
	case byCount:
		gate = opMissGateCount
	default:
		return opMissGateNone, 0
	}
	lastOpMissSampleAt, lastOpMissSampleTotal = now, total
	return gate, elapsed
}

// recordedAfterOp は kind/key の控えが since より**後に**来たかと、その遅れを返す。
// 呼ぶ側は fileOpMu を握らないこと。
func recordedAfterOp(kind fileOpKind, key string, since time.Time) (bool, time.Duration) {
	fileOpMu.Lock()
	e, ok := fileOps[fileOpKey{kind: kind, path: key}]
	fileOpMu.Unlock()
	if !ok || !e.at.After(since) {
		return false, 0
	}
	return true, e.at.Sub(since)
}

// attributeFileOp は削除・名前変更 1 件に実行主体を引き当てる。
// 戻り値が true なら**待ち行列に渡した**ので、呼ぶ側はここでは送らない
// （ワーカーが送る）。false なら evt をそのまま送る。
//
// ★**通知のループから切り出してある。** 3 つの枝（通知の瞬間に当たる／
// 待ち行列に入る／溢れて即送信）のうち、**溢れの枝だけが検査から届かない**
// ままだった —— ループは `ReadDirectoryChangesW` のハンドルが無いと動かない。
// 計器を足すのに合わせて関数にした。**判断は 1 行も変えていない。**
func attributeFileOp(d *fileActorDeferrer, evt *collector.FileEvent, op fileOpKind,
	fullPath string, now time.Time) (deferred bool) {
	if name, pid, found := takeFileOpNow(op, fullPath); found {
		evt.Username, evt.PID = name, pid
		return false
	}
	if d != nil && d.offerOp(*evt, op, now) {
		return true
	}
	key := lookupKeyFor(fullPath)
	if d != nil {
		fileActorDeferredOverflow.Add(1)
		// ★**溢れた分だけを母集団にして「待てていれば当たっていたか」を測る**
		// （`file_actor_overflow.go`。13-5 の 3）。既にある `recorded_later` の
		// 標本は**外れとして確定したもの**を見ており、母集団が違う（13-4）。
		noteFileOpOverflow(op, key, now)
	}
	noteFileOpMiss(op, key, fullPath)
	return false
}

// fileOpForAction は RDCW の操作名に対応する控えの種類を返す。
func fileOpForAction(action string) (fileOpKind, bool) {
	switch action {
	case "delete":
		return fileOpDelete, true
	case "rename":
		return fileOpRename, true
	}
	return 0, false
}
