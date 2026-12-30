//go:build windows

package windows

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/edr-platform/agent/internal/telemetry"
)

// ETW の「生きているのに何も来ない」を見つける。
//
// ★**セッションが Running であることは、配送されている証拠にならない。**
// 2026-09-16 に検証端末で実測した形がこれだった:
//
//	logman query -ets          → EDR-Agent-NamedPipe ... Running
//	エージェントのプロセス      → 96 時間連続稼働・単一インスタンス
//	そのセッション由来の記録    → 起動以来 0 件
//
// `superviseETWSession` が再確立するのは **ProcessTrace が戻ったとき**だけで
// ある。セッションを他者に奪われた場合はそれで拾えるが、上のように
// 「購読は成立しているのに配送されない」形は、何も起きていないのと区別が
// 付かないまま静かに続く。実際この間、Windows のファイル実行主体の記録は
// 全滅していたが、**サーバ側にもログにも何一つ出なかった**。
//
// ここは報告だけを行う。**直しに行かない理由**は、いまの時点では原因が
// 特定できていないからである（購読側が死んでいるのか、記録側の絞り込みが
// 全部落としているのか）。当てずっぽうで再確立すると、原因が別だったときに
// 「直したつもり」で覆い隠すことになる。まず数える。
//
// ── ★報告がサーバに届いていなかった（2026-09-25 訂正）──────────────
//
// 最初の版は沈黙を `slog.Warn` にしか出していなかった。**この仕組みを作った
// 動機が「96 時間サーバ側に何も出なかった」だったのに、直した後もサーバ側
// には何も出なかった。** fleet 画面は緑のまま、ログは端末の中にしか無い。
//
// ETW の起動失敗をサーバに届ける経路は既にある（`etw_status.go` の
// `telemetry.Set(..., ModeFailed, ...)` → ハートビートの `telemetry_mode` →
// `agents.telemetry_mode`）。沈黙もそこに載せる。配送が戻ったら
// `telemetry.Forget` で消す —— ETW のセンサーは「動いていない」事実だけを
// 登録する約束なので（`etw_status.go`）、戻ったら登録そのものを外す。

// etwLivenessInterval は静かさを確かめる間隔。
const etwLivenessInterval = 10 * time.Minute

// ── どのセッションを見張るか（P1-22 項目 4、2026-11-16）──────────────
//
// ★**以前は 9 本中 1 本（NamedPipe）しか登録していなかった。**
// RemoteThread はキーワードの 1 桁誤り（0x2）で 3 か月半 1 件も届いて
// いなかったが、登録が無いので端末は何も言わなかった。届いた件数を
// 数えていれば 30 分で赤になっていた。
//
// 見張るのは「OS が動いていれば必ず流れる」プロバイダだけ。実測
// （ENDPOINT-01、541 秒の Buffers Written の増分）:
//
//	NamedPipe(Kernel-File) 644   Registry 623   KernelNetwork 194
//	ImageLoad 55   DNSClient 9   RemoteThread **0**（上の誤り）
//
// **数えるのは「届いた件数」（絞り込みの前）。** 「送出した件数」は種別
// ごとに平常の流量が違い、静かな端末で誤って赤になる。0x2 の形
// （何も届かない）はこれで捕まる。「届いているのに何も送出しない」形
// （Kernel-File が NPFS を出さなかった pipe_created）は、この数え方では
// 捕まらない —— そちらはサーバ側の `CategoryHasInput` が見る。
const (
	// etwSilentAlwaysFlowing: 実測で 1 分あたり数〜数十バッファ流れるもの。
	// 30 分 1 件も来ないのは静かなのではなく壊れている。
	etwSilentAlwaysFlowing = 30 * time.Minute
	// etwSilentDNS: DNS は 1 分に 1 バッファ程度。名前解決の少ない端末も
	// あるので余裕を取る。
	etwSilentDNS = 2 * time.Hour
)

// etwLivenessExempt は、わざと見張らないセッションとその理由。
//
// **静かなのが正常なもの。** 見張ると、PowerShell を何時間も使わない
// 普通の端末が「壊れている」と報告される。検証端末で毎時届いているのは
// SSM が PowerShell を回しているからで、お客様の端末の姿ではない。
//
// ★`etw_liveness_coverage_test.go` が、`goSuperviseETWSession` を呼ぶ
// ファイルは「`registerETWLiveness` を呼ぶか、ここに理由があるか」の
// どちらかであることを確かめる。**新しいセッションを足して黙って
// 見張りの外に置くことはできない。**
var etwLivenessExempt = map[string]string{
	"EDR-Agent-Script":      "PowerShell が動いたときだけ流れる",
	"EDR-Agent-PSModule":    "PowerShell のモジュールログ。同じ",
	"EDR-Agent-WMIActivity": "WMI の利用は端末次第。検証端末の流量は監視ツール由来の可能性がある",
	"EDR-Agent-KillAudit":   "保護対象への終了要求が来たときだけ流れる",
}

type etwLivenessSource struct {
	name string
	// sensor は telemetry に載せる名前（`etw_status.go` の sensorETW*）。
	// サーバの `agents.telemetry_mode` に届くのはこちら。
	sensor string
	// silentAfter はこの長さだけ 1 件も増えなければ異常とみなす時間。
	//
	// **種別ごとに違う。** 名前付きパイプの作成のように「生きたホストなら
	// 常に流れている」ものは短くてよいが、稀にしか起きない種別に同じ値を
	// 当てると、正常な静けさを毎回異常として報告することになる。
	// 呼び出し側が、その provider の実際の流量を見て決めること。
	silentAfter time.Duration
	count       func() uint64

	last     uint64
	lastMove time.Time
	reported bool
}

var (
	etwLivenessMu      sync.Mutex
	etwLivenessSources []*etwLivenessSource

	// 監視ループはプロセスの寿命で 1 本だけ回す。
	//
	// ★**以前は最初の登録者の ctx で回していた。** その購読を止める
	// （`ETWPipeCollector.Stop`）とループも止まり、`sync.Once` は消費済みなので
	// 二度と始まらない —— **他の購読の監視まで黙って止まっていた。** いまは
	// ループを誰の ctx にも縛らず、各購読は自分の ctx が終わったら登録を外す。
	etwLivenessOnce   sync.Once
	etwLivenessCtx    context.Context
	etwLivenessCancel context.CancelFunc
)

// registerETWLiveness は「この購読から何件届いたか」を数える関数を預ける。
//
// count は単調増加する累計であること（リセットすると静止と見分けが付かない）。
// ctx が終わると登録を外す（止めた購読を「沈黙している」と報告しないため。
// 報告中だったならサーバ側の赤も消す）。
func registerETWLiveness(ctx context.Context, name, sensor string, silentAfter time.Duration, count func() uint64) {
	src := &etwLivenessSource{
		name:        name,
		sensor:      sensor,
		silentAfter: silentAfter,
		count:       count,
		last:        count(),
		lastMove:    time.Now(),
	}
	etwLivenessMu.Lock()
	etwLivenessSources = append(etwLivenessSources, src)
	etwLivenessMu.Unlock()

	go func() {
		<-ctx.Done()
		unregisterETWLiveness(src)
	}()

	etwLivenessOnce.Do(func() {
		lctx, cancel := context.WithCancel(context.Background())
		etwLivenessMu.Lock()
		etwLivenessCtx, etwLivenessCancel = lctx, cancel
		etwLivenessMu.Unlock()
		GoSupervised(func() { watchETWLiveness(lctx) })
	})
}

// unregisterETWLiveness は購読を監視から外す。
func unregisterETWLiveness(src *etwLivenessSource) {
	etwLivenessMu.Lock()
	defer etwLivenessMu.Unlock()
	for i, s := range etwLivenessSources {
		if s == src {
			etwLivenessSources = append(etwLivenessSources[:i], etwLivenessSources[i+1:]...)
			break
		}
	}
	if src.reported {
		// 止めた購読の「沈黙」を残すと、サーバ側で赤が消えない。
		telemetry.Forget(src.sensor)
		src.reported = false
	}
}

// watchETWLiveness は登録された購読の静止を定期的に確かめる。
func watchETWLiveness(ctx context.Context) {
	t := time.NewTicker(etwLivenessInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			checkETWLiveness(time.Now())
		}
	}
}

// checkETWLiveness は now 時点で静止している購読を報告する。
// 時刻を引数に取るのは、試験が待たずに確かめられるようにするため。
func checkETWLiveness(now time.Time) {
	etwLivenessMu.Lock()
	defer etwLivenessMu.Unlock()

	for _, s := range etwLivenessSources {
		n := s.count()
		if n != s.last {
			if s.reported {
				// **戻ったことも言う。** 落ちたことだけ報告して復帰を黙ると、
				// ログを読む人は「まだ死んでいる」と思い続ける。
				slog.Info("ETW購読への配送が再開しました",
					"session", s.name, "events_total", n,
					"silent_for", now.Sub(s.lastMove).Round(time.Second).String())
				telemetry.Forget(s.sensor)
				s.reported = false
			}
			s.last = n
			s.lastMove = now
			continue
		}
		if s.reported || now.Sub(s.lastMove) < s.silentAfter {
			continue
		}
		silent := now.Sub(s.lastMove).Round(time.Second)
		slog.Warn("ETWセッションは動いていますが、この購読に1件も届いていません。"+
			"`logman query -ets` で Running でも配送が止まっていることがあります",
			"session", s.name,
			"silent_for", silent.String(),
			"events_total", n)
		// **サーバに届く形で残す。** ログだけでは端末の中にしか無い。
		// 報告は戻るまで立ち続けるので、ログのように流れて消えることもない。
		telemetry.Set(s.sensor, telemetry.ModeFailed, fmt.Sprintf(
			"ETW セッション %s は動いているが、%s 1 件も届いていない", s.name, silent))
		s.reported = true
	}
}

// resetETWLivenessForTest は試験のために登録を空にし、監視ループも止める。
//
// ★**sync.Once も戻す。** 以前は登録だけを空にしていたので、2 本目以降の
// 試験では監視ループが一度も始まらず、**ループ（ticker）が壊れていても
// 試験は緑のままだった**（どの試験も checkETWLiveness を直接呼んでいた）。
func resetETWLivenessForTest() {
	etwLivenessMu.Lock()
	for _, s := range etwLivenessSources {
		if s.reported {
			telemetry.Forget(s.sensor)
		}
	}
	etwLivenessSources = nil
	if etwLivenessCancel != nil {
		etwLivenessCancel()
		etwLivenessCancel = nil
	}
	etwLivenessOnce = sync.Once{}
	etwLivenessMu.Unlock()
}
