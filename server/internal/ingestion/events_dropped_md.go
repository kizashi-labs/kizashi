package ingestion

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/tick"
)

// ─── 端末で起きたテレメトリの欠落を受ける（2026-12-11） ─────────────────────
//
// 端末は欠落を「起動してからの累計」でハートビートのメタデータに載せる
// （agent/internal/telemetryloss。proto を増やさない、x-protection-mode と同じ形）:
//
//	x-events-dropped: etw_events_lost=12,spool_evicted_batches=3
//
// 以前は欠落がどこからもサーバへ届いておらず、heartbeat の events_buffered も
// サーバは読んでいなかった。ENDPOINT-01 の agent.log には欠落の行が 0 で、
// 「欠落 0」ではなく「数えていない」だった。
//
// ★**理由の名前は許可リストで受ける。** メタデータは端末が決める値なので、
// 知らない名前をラベルにすると系列を外から増やせる（label_cardinality の検査と
// 同じ理由）。名前を足すときは agent/internal/telemetryloss/loss.go と揃えること
// （TestEventsDroppedWireNamesMatchTheAgent が両方を見る）。
const mdEventsDropped = "x-events-dropped"

var droppedReasons = map[string]bool{
	"spool_evicted_batches":    true,
	"spool_unreadable_batches": true,
	"send_failed_events":       true,
	"file_queue_full":          true,
	"etw_events_lost":          true,
	"etw_rt_buffers_lost":      true,
	// Linux の eBPF がリングバッファの満杯で捨てたイベント（見直し B14）。
	// 内訳（センサー・場所）は端末のログ「[ebpf] リングバッファが満杯」に出る。
	"ebpf_ringbuf_full": true,
	// eBPF のリングバッファから読めたが、短すぎるか解析できずに捨てた記録。
	// .o と agent の構造体の食い違いで起きる全センサーの合計（内訳は端末のログ「[ebpf] 形の合わない記録」）。
	"ebpf_record_malformed": true,
}

// 許可した理由の系列を起動時に 0 で作っておく。
//
// ★作らないと、最初の欠落で系列が**正の値で**生まれる。increase() は
// 生まれる前の値を知らないので、その最初の欠落を 0 の増加と見て
// EDRAgentTelemetryDropped が鳴らない（Codex の指摘）。0 から始めておけば、
// 最初の 1 件から増加として見える。
func init() {
	for reason := range droppedReasons {
		metrics.AgentEventsDropped.WithLabelValues(reason).Add(0)
	}
}

// eventsDroppedFromMD は x-events-dropped を読む。無ければ (nil, nil)
// （欠落 0 か、送らない古い agent）。読めない項目があれば読めた分と誤りを返す
// —— 1 項目の綴り違いで他の欠落まで捨てない。知らない理由は黙って飛ばさず
// 誤りに入れる（片側だけ名前を変えたことに気づけるように）。
func eventsDroppedFromMD(md metadata.MD) (map[string]uint64, error) {
	raw := strings.TrimSpace(heartbeatMD(md, mdEventsDropped))
	if raw == "" {
		return nil, nil
	}
	out := map[string]uint64{}
	var bad []string
	for _, kv := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			bad = append(bad, kv)
			continue
		}
		if !droppedReasons[k] {
			bad = append(bad, k)
			continue
		}
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			bad = append(bad, kv)
			continue
		}
		out[k] = n
	}
	if len(bad) > 0 {
		return out, fmt.Errorf("x-events-dropped に読めない項目があります: %q", bad)
	}
	return out, nil
}

// fleetLossTracker は端末ごとの前回の累計を持ち、差分を
// edr_agent_events_dropped_total{reason} に足す。あわせて退避中のイベント数の
// 最大（edr_agent_events_buffered_max）を出す。
//
// ★**初めて見た端末の累計は数えない（基準にするだけ）。** ingestion を
// 入れ替えると全端末の累計を数え直すことになり、過去の欠落が「いま起きた」
// ように見えて警報が鳴る。最初の値は INFO に出す。agent の再起動（累計が
// 前回より小さい）は、新しい累計をそのまま差分にする。
//
// ★**前回の累計は DB（agents.events_dropped、migration 595）に置く。**
// ingestion は複数台で動きうる（Helm の既定は 2 台）。台ごとのメモリに持つと
// 基準が台ごとに別になり、端末が別の台へ繋ぎ直すたびに同じ欠落を数え直す
// （Codex の指摘）。DB の行を 1 文で読み替えるので、どの台が受けても同じ基準から
// 差分を取る。base が nil のとき（試験・DB の無い構成）だけメモリに持つ。
type fleetLossTracker struct {
	mu       sync.Mutex
	base     LossBaseline
	last     map[string]map[string]uint64
	buffered map[string]bufferedObs
	now      func() time.Time
}

// LossBaseline は前回の累計を cur に置き換え、直前の値を返す。seen が false なら
// 基準がまだ無かった。store.AgentStore.SwapEventsDropped が満たす。
type LossBaseline interface {
	SwapEventsDropped(ctx context.Context, agentID string, cur map[string]uint64) (prev map[string]uint64, seen bool, err error)
	// ZeroEventsDropped は基準を 0 にする。既に 0 なら書かない。
	ZeroEventsDropped(ctx context.Context, agentID string) error
}

type bufferedObs struct {
	n  uint64
	at time.Time
}

// bufferedFreshFor より古い報告は最大から外す（止まった端末の値を残さない）。
const bufferedFreshFor = 10 * time.Minute

func newFleetLossTracker(base LossBaseline) *fleetLossTracker {
	return &fleetLossTracker{
		base:     base,
		last:     map[string]map[string]uint64{},
		buffered: map[string]bufferedObs{},
		now:      time.Now,
	}
}

// observe は 1 回のハートビートを取り込み、この回で増えた欠落を返す。
//
// 欠落の報告が空（agent は全部 0 なら載せない）の回は、基準を 0 にする
// （既に 0 なら書かない）。0 を基準に残さないと、欠落の無い端末に初めて
// 欠落が出た回が「基準の無い 1 回目」になって数えられず、agent が再起動して
// 0 に戻ったあとの欠落も前回との差でしか数えられない（130 → 0 → 150 を 20 と
// 数える。Codex の指摘）。
func (t *fleetLossTracker) observe(ctx context.Context, agentID string, dropped map[string]uint64, eventsBuffered uint64) map[string]uint64 {
	t.mu.Lock()
	t.buffered[agentID] = bufferedObs{n: eventsBuffered, at: t.now()}
	t.refreshBufferedLocked()
	t.mu.Unlock()

	if len(dropped) == 0 {
		if err := t.zero(ctx, agentID); err != nil {
			slog.Warn("端末の欠落の累計の基準を 0 にできませんでした",
				"agent", agentID, "error", err)
		}
		return nil
	}
	prev, seen, err := t.swap(ctx, agentID, dropped)
	switch {
	case err != nil:
		// 基準が読めない回は数えない（数え直すより、1 回分を落とす方を選ぶ）。
		// 落としたことは WARN に残す。次に読めた回は、その時点の基準との差で
		// 数えるので、落とした分は次の回の差分に含まれる（失われるのは「いつ」だけ）。
		slog.Warn("端末の欠落の累計を基準と突き合わせられませんでした（この回は次の回にまとめて数えます）",
			"agent", agentID, "error", err)
		return nil
	case !seen:
		slog.Info("端末の欠落の累計を基準として控えました（この値は数えません）",
			"agent", agentID, "dropped", dropped)
		return nil
	default:
		return addLossDelta(prev, dropped)
	}
}

// addLossDelta は前回の累計 prev と今回の累計 cur の差を数えて返す。累計が
// 減った理由は agent の再起動なので、新しい累計をそのまま差分にする。
func addLossDelta(prev, cur map[string]uint64) map[string]uint64 {
	var delta map[string]uint64
	for reason, c := range cur {
		d := c
		if old := prev[reason]; c >= old {
			d = c - old
		}
		if d > 0 {
			if delta == nil {
				delta = map[string]uint64{}
			}
			delta[reason] = d
			metrics.AgentEventsDropped.WithLabelValues(reasonLabel(reason)).Add(float64(d))
		}
	}
	return delta
}

// zero は基準を 0 にする。DB が無ければメモリで行う。
func (t *fleetLossTracker) zero(ctx context.Context, agentID string) error {
	if t.base != nil {
		return t.base.ZeroEventsDropped(ctx, agentID)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.last[agentID] = map[string]uint64{}
	return nil
}

// swap は前回の累計を dropped に置き換える。DB が無ければメモリで行う。
func (t *fleetLossTracker) swap(ctx context.Context, agentID string, dropped map[string]uint64) (map[string]uint64, bool, error) {
	if t.base != nil {
		return t.base.SwapEventsDropped(ctx, agentID, dropped)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	prev, seen := t.last[agentID]
	next := make(map[string]uint64, len(dropped))
	for k, v := range dropped {
		next[k] = v
	}
	t.last[agentID] = next
	return prev, seen, nil
}

// refreshBufferedLocked は古い報告を外して最大を出し直す（t.mu を持って呼ぶ）。
func (t *fleetLossTracker) refreshBufferedLocked() {
	now := t.now()
	var maxBuf uint64
	for id, o := range t.buffered {
		if now.Sub(o.at) > bufferedFreshFor {
			delete(t.buffered, id)
			continue
		}
		if o.n > maxBuf {
			maxBuf = o.n
		}
	}
	metrics.AgentEventsBufferedMax.Set(float64(maxBuf))
}

// refreshBuffered はハートビートが来なくても古い報告を外す。
func (t *fleetLossTracker) refreshBuffered() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refreshBufferedLocked()
}

// runExpiry は 1 分ごとに refreshBuffered を呼ぶ（プロセスが生きている間）。
//
// ★observe の中だけで外していると、最後に報告した端末が切れたあと誰も
// ハートビートを送らなければ、古い最大が scrape され続ける（Codex の指摘）。
// 10 分の窓を、ハートビートの有無に関係なく守るための見回り。
//
// 回ったことは tick.Run で残す（edr_scheduler_last_run_timestamp_seconds）。
// 止まっていると最大が古いまま残るので、「動いていて 0」と「一度も動いて
// いない」を外から分けられるようにする。
func (t *fleetLossTracker) runExpiry(every time.Duration) {
	tick.Register(lossExpiryWorker, every)
	tk := time.NewTicker(every)
	defer tk.Stop()
	for range tk.C {
		tick.Run(context.Background(), lossExpiryWorker, func(context.Context) {
			t.refreshBuffered()
		})
	}
}

// lossExpiryWorker は runExpiry が tick に名乗る名前。
const lossExpiryWorker = "ingestion_events_buffered_expiry"

// reasonLabel は許可リストを通った名前だけをラベルに使う（二重の柵）。
func reasonLabel(reason string) string {
	if droppedReasons[reason] {
		return reason
	}
	return "other"
}
