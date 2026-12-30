//go:build windows

package windows

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

const (
	// pipeSessionName is a dedicated ETW session for named-pipe creation.
	pipeSessionName = "EDR-Agent-NamedPipe"
	// kernelFileGUID is the Microsoft-Windows-Kernel-File provider. Named pipes are
	// file objects under \Device\NamedPipe\, so their creation surfaces as Kernel-File
	// Create events. (Sysmon uses a minifilter for EID 17/18; the Kernel-File ETW route
	// is the driver-free mirror of our other ETW sensors — see the volume note below.)
	kernelFileGUID = "{edd08927-9cc4-4e65-b970-c2560fb5c289}"
	// keywordFileCreate = KERNEL_FILE_KEYWORD_CREATE, keywordFileCreateNew =
	// KERNEL_FILE_KEYWORD_CREATE_NEW_FILE. Both are enabled so pipe creation is caught
	// whether the OS reports it as a Create (open of the pipe device) or a new-file
	// create; the \Device\NamedPipe\ path filter drops all non-pipe file activity.
	keywordFileCreate    uint64 = 0x80
	keywordFileCreateNew uint64 = 0x1000
	// KERNEL_FILE_KEYWORD_DELETE_PATH / RENAME_SETLINK_PATH。削除・名前変更の
	// 実行主体を引くため（file_actor_ops.go）。**量は小さい**: 検証端末で
	// 10 分に削除 20・名前変更 20（CREATE は 60 秒で 22,594）。
	//
	// ★**この「量は小さい」は定常のときだけ。** 実機 70 時間の実測で、
	// 大量削除を行うインストーラ 1 つが**同じ 10 分に 53,627 件**出した
	// （`docs/results/live-20261008-windows-file-actor-shelf-overflow.md` の 9-3）。
	keywordFileDeletePath uint64 = 0x400
	keywordFileRenamePath uint64 = 0x800
	// KERNEL_FILE_KEYWORD_FILENAME。**ディレクトリをまたぐ移動の「移動元」を
	// 運ぶのはこれ 1 つだけ**（下の 11 の注記と同じ文書の 12-4）。
	//
	// ★**値段を測ってから入れた。** 件数は既存のマスクの中位 0.3%・p90 1.2%
	// だが、裾では超える —— 上限にも損失にも当たっていない窓で
	// `FILENAME` 9,343 件/秒 対 既存 8,008 件/秒＝116.7%（同じ文書の 14-4）。
	// その「2.2 倍の取り込み」が払えるかを 15 節で測った実測値:
	//
	//	追加分の処理費用  7.4us/件（3 段の負荷で傾きを採ったもの）
	//	9,343 件/秒 なら  69ms/秒 ＝ **1 コアの 7.0%**（検証端末は 2 vCPU）
	//	19,839 件/秒 まで `events_lost` も `rt_buffers_lost` も **0**
	//	                  （＝見積りの 17,352 件/秒を**上回る**実測で取りこぼし無し）
	//
	// **安いのは「件数が小さいから」ではない。** 1 件あたりが安いからで、
	// 裾で件数が倍になっても足りている。
	keywordFileName uint64 = 0x10

	// Kernel-File のイベント番号（実測で確認: 26 と 27 は FilePath を持つ）。
	//
	// ★**この 2 つでは原理的に引けない操作がある。** 実機の ETW を直接採って
	// 確かめた（2026-11-02〜03、ENDPOINT-01。同じ文書の 12 節。採取は
	// `scripts/probe-kernelfile-delete-etw.ps1`）:
	//
	//   - **ディレクトリをまたぐ移動の「移動元」は、26 にも 27 にも出ない。**
	//     27 の `FilePath` は**移動先**で、移動元を持つフィールドが無い
	//     （中身は `Irp` / `FileObject` / `FileKey` / `ExtraInformation` /
	//     `IssuingThreadId` / `InfoClass` / `FilePath` だけ）。移動元の名前を
	//     運ぶのは `NameDelete`(11)・キーワード `FILENAME`(0x10) **だけ**で、
	//     そこは購読していない。
	//     **人が使っていない端末の削除の外れは、ほぼ全部これ 1 つ** ——
	//     SSM Agent が毎分 `…\channels\health\tmp\surveyor-N` を作り、1 つ上へ
	//     移し、1 秒後に消す。RDCW は削除を 2 件出すが 26 は後者にしか出ないので、
	//     付与率は構造的に約 50% で止まる（同端末の実測 48.1%）
	//   - **`FILE_FLAG_DELETE_ON_CLOSE` と `cmd /c del` は 26 も 27 も出さない。**
	//     独立な 3 つのマスク（0x400 / 0xc10 / 0x1c90）で再現した。11 の実行主体も
	//     System(pid 4) なので、**どのキーワードを足しても実行主体は引けない**
	//
	// ★**11 を足した（15 節）。** 値段は `keywordFileName` の注記にある。
	// ただし 11 は 26 / 27 と**同じ扱いにはできない**。下の 3 つは実測に
	// 根拠があるので、外すと誤った主体を報告するようになる:
	//
	//   - **`pid == 4`（System）は控えない。** 純粋な削除では最後のハンドルが
	//     閉じたあとに System が名前を外すので、11 の主体は本人ではない
	//     （21 観察中 19 が pid 4。残り 2 は本人なので、**pid 4 を外すことは
	//     「残った pid が本人である保証」にはならない** —— 取りこぼさないための
	//     措置であって、正しさの証明ではない）
	//   - **同じパスに 26 が来ていたら 26 を勝たせる。** 11 は 26 の約 285ms
	//     **後**に来るので、無条件に上書きすると pid 4 が本人を潰す
	//     （`recordFileOp` の `keepExisting`）
	//   - **10（NameCreate）は控えない。** 受け取るだけで捨てる。足さないと
	//     `FileName` を持つ他のイベントと一緒に**作成の棚**へ流れ込み、
	//     監視ルートの中では作成側の棚（4,096）を倍以上の勢いで押す
	//     （実測: 棚へ入る候補が 464,241 → 1,042,434 件/60s。15 節）
	//
	// ★**マスクを 16 進で読み違えないこと。** `0x810` は
	// `FILENAME|RENAME_SETLINK_PATH` で、`DELETE_PATH` を**含まない**
	// （3 つ並べるなら `0xc10`）。この取り違えで 476 秒ぶん「26 は出ない」と
	// 誤って読み、ありもしない `CREATE` 依存を文書に書いた（12-6 に記録）。
	// **`0x400` 単独でも 26 は出る。** マスクは目で読まず `&` で確かめ、
	// 対照は 1 ビットずつ変える。
	kernelFileEventDeletePath uint16 = 26
	kernelFileEventRenamePath uint16 = 27
	// 10 / 11 はキーワード `FILENAME`(0x10)。**パスは `FileName` に入る**
	// （26 / 27 は `FilePath`。取り違えると棚が空のまま静かに通る）。
	kernelFileEventNameCreate uint16 = 10
	kernelFileEventNameDelete uint16 = 11
	// 実行主体として控えない PID。純粋な削除では名前を外すのが System で、
	// その 11 を控えると**削除していないプロセスを削除者として報告する**。
	systemProcessID uint32 = 4

	// pipeMatchAnyKeyword は establishETW が購読に渡すマスクそのもの。
	//
	// ★**1 か所にしてあるのは検査のため。** 検査側で同じ式をもう一度書くと、
	// **購読から 0x10 を落としても検査は自分の式を見て緑のまま**になる。
	// 実測で踏んだ: `establishETW` の `|` を 1 つ消しても、10 / 11 を見る
	// 検査 4 本が全部通った（「名前だけ比べる形のゲート」の死角）。
	//
	// なお、ここを読む検査でも **`prov.MatchAnyKeyword` への代入そのものを
	// 書き換える変異は捕まらない**（代入 1 行ぶんの隙は残る）。それを閉じるには
	// 実機で ETW を張るしかなく、CI では走らない。
	pipeMatchAnyKeyword = keywordFileCreate | keywordFileCreateNew |
		keywordFileDeletePath | keywordFileRenamePath | keywordFileName
)

// ETWPipeCollector captures named-pipe creation via ETW for C2 named-pipe
// detection (Cobalt Strike & clones). It subscribes to Microsoft-Windows-Kernel-
// File with the Create keywords and forwards only paths under \Device\NamedPipe\,
// emitted as a pipe_created finding through the event sender (no proto change).
//
// NOTE (volume): the Create keyword delivers ALL file creates on the host, filtered
// down to pipes in the callback. This is opt-in (EDR_AGENT_ETW, shared with the
// other ETW sensors) and additive; a production-grade lower-overhead source is a
// named-pipe minifilter (as Sysmon uses). The exact create EventID / property names
// are validated on a real box (方針A: code-first, real-box firing is follow-up).
type ETWPipeCollector struct {
	cancel      context.CancelFunc
	agentID     string
	sender      collector.EventSender
	etwSession  *etw.RealTimeSession
	etwConsumer *etw.Consumer
}

func NewETWPipeCollector() *ETWPipeCollector {
	return &ETWPipeCollector{}
}

// Start begins named-pipe monitoring (pipe_poll.go, always on) and the
// Kernel-File ETW session (default ON, opt-out via EDR_AGENT_ETW_SENSORS=0, or
// force-on via EDR_AGENT_ETW=1).
//
// ★**The ETW session no longer yields pipes** — Kernel-File never reports NPFS
// (P1-22, measured 2026-11-16). It stays because it is the source of the file
// actor (recordFileActor) and of delete/rename (recordFileOp). pipe_created now
// comes from listing \\.\pipe\*, which is not ETW and so is not behind the ETW
// opt-out.
func (c *ETWPipeCollector) Start(ctx context.Context, agentID string, sender collector.EventSender) error {
	c.agentID = agentID
	c.sender = sender
	if sender == nil {
		return nil
	}
	ctx, c.cancel = context.WithCancel(ctx)
	GoSupervised(func() { c.runPipePoll(ctx) })
	slog.Info("名前付きパイプ監視を開始しました (\\\\.\\pipe\\ の一覧を 2 秒ごとに比較)")
	if !etwSensorsEnabled() {
		return nil
	}
	if err := c.startETW(ctx); err != nil {
		etwSensorFailed(sensorETWPipe, err)
		return nil
	}
	slog.Info("ETW ファイル主体の購読を開始しました (Microsoft-Windows-Kernel-File)")
	return nil
}

func (c *ETWPipeCollector) startETW(ctx context.Context) error {
	cons, err := c.establishETW(ctx)
	if err != nil {
		return err
	}
	goSuperviseETWSession(ctx, pipeSessionName, cons, c.establishETW, c.teardownETW)

	// この購読は Kernel-File の CREATE キーワードで、**生きた Windows なら
	// 常時流れている**（ファイルの作成だけでなくオープンでも飛ぶため、
	// 検証端末の実測では棚が 5 秒で 4,096 件埋まる勢いだった）。
	// 15 分 1 件も来ないのは、静かなのではなく壊れている。
	registerETWLiveness(ctx, pipeSessionName, sensorETWPipe, 15*time.Minute, pipeETWDelivered.Load)
	return nil
}

func (c *ETWPipeCollector) establishETW(ctx context.Context) (*etw.Consumer, error) {
	prov, err := etw.ParseProvider(kernelFileGUID)
	if err != nil {
		return nil, fmt.Errorf("resolve kernel-file provider: %w", err)
	}
	// Restrict to the create keywords so we receive file-create events (not the
	// read/write/setinfo firehose); the callback then keeps only \Device\NamedPipe\.
	prov.MatchAnyKeyword = pipeMatchAnyKeyword
	prov.EnableLevel = 0xFF

	session := etw.NewRealTimeSession(pipeSessionName)
	if err := session.EnableProvider(prov); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("enable provider: %w", err)
	}

	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	consumer.EventCallback = func(e *etw.Event) error {
		c.handleETWEvent(e)
		return nil
	}
	if err := consumer.Start(); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("start consumer: %w", err)
	}

	c.etwSession = session
	c.etwConsumer = consumer
	return consumer, nil
}

func (c *ETWPipeCollector) teardownETW() {
	consumer, session := c.etwConsumer, c.etwSession
	c.etwSession, c.etwConsumer = nil, nil
	if consumer != nil {
		_ = consumer.Stop()
	}
	if session != nil {
		_ = session.Stop()
	}
}

// pipeETWDelivered はこの購読に届いた ETW イベントの累計。
// **ファイル実行主体の記録 (file_actor.go) もこの購読に相乗りしている**ので、
// ここが止まると Windows の file イベントから利用者名が消える。
var pipeETWDelivered atomic.Uint64

// handleETWEvent turns a Kernel-File create whose target is a named pipe into a
// pipe_created finding. Non-pipe file creates are dropped in-callback (cheap prefix
// check), keeping the per-event cost minimal despite the create firehose.
func (c *ETWPipeCollector) handleETWEvent(e *etw.Event) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("ETW名前付きパイプ処理でパニックを回復しました", "panic", r)
		}
	}()

	// **届いた件数をここで数える。** 捨てる前、名前が取れる前に数えるのは、
	// 「配送が止まった」と「配送はされているが中身が想定と違う」を
	// 分けるため。前者しか etw_liveness は見ない。
	pipeETWDelivered.Add(1)

	// **削除・名前変更は別の棚へ。** 名前は FileName ではなく FilePath に入る
	// （実測）。パイプの判定にも作成の棚にも流さない。
	if op, ok := fileOpForETWEvent(e.System.EventID); ok {
		if p, ok := e.GetPropertyString("FilePath"); ok && p != "" {
			recordFileOp(op, p, e.System.Execution.ProcessID, false)
		}
		return
	}

	// **`FILENAME` の 2 つはここで引き取る。** 下へ落とすと作成の棚に入る
	// （上の `keywordFileName` / 11 の注記）。
	switch e.System.EventID {
	case kernelFileEventNameDelete:
		// 移動元の消滅。これを運ぶのは 11 だけで、実行主体は本人のことがある。
		if e.System.Execution.ProcessID == systemProcessID {
			return
		}
		if p, ok := e.GetPropertyString("FileName"); ok && p != "" {
			// keepExisting=true: 同じパスに 26 が来ていたらそれを勝たせる。
			recordFileOp(fileOpDelete, p, e.System.Execution.ProcessID, true)
		}
		return
	case kernelFileEventNameCreate:
		// 名前が現れたことは、削除・名前変更の実行主体の役には立たない。
		// **作成の棚にも入れない** —— 作成は 12 / 30 から控えており、同じ鍵を
		// もう一度書くために棚の勢いを倍にする理由が無い。
		return
	}

	name, ok := e.GetPropertyString("FileName")
	if !ok || name == "" {
		return
	}
	// **捨てる前に拾う。** この購読は CREATE キーワードでホスト上の全ファイル
	// 作成を受け取っており、下の行でパイプ以外を捨てている。ETW は
	// `System.Execution.ProcessID` を持つので、`ReadDirectoryChangesW` 側が
	// 報告できない「誰が作ったか」はここにしかない（P4-14 / file_actor.go）。
	recordFileActor(name, e.System.Execution.ProcessID)

	// ★**ここでパイプを判定していたが、届かない。** Kernel-File は NPFS を
	// 報告しない（P1-22、2026-11-16 実測）。pipe_created は pipe_poll.go から出す。
}

// fileOpForETWEvent は Kernel-File のイベント番号を、控えの種類に直す。
func fileOpForETWEvent(id uint16) (fileOpKind, bool) {
	switch id {
	case kernelFileEventDeletePath:
		return fileOpDelete, true
	case kernelFileEventRenamePath:
		return fileOpRename, true
	}
	return 0, false
}

func (c *ETWPipeCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}
