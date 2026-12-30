// Package telemetryloss は「端末で起きたテレメトリの欠落」を 1 か所で数える。
//
// ## なぜ要るのか（2026-12-11 の見直し）
//
// 欠落の経路は複数あるのに、**どれもサーバへ届いていなかった**:
//
//	ETW の EventsLost             セッションを止めるときしか ControlTrace を呼ばず、読まない
//	退避バッファの古い順の追い出し  transport/buffer.go の dropOldest。数えない
//	送信の失敗                     main の flush が WARN を 1 行出すだけ
//	ファイルの送信キュー飽和        collector.EmitFile は数えるが、端末のログにしか出ない
//
// health.Reporter.RecordDropped は呼び出し元が 0 で、Reporter 自体も製品の
// agent から使われていない。ENDPOINT-01 の agent.log 51MB（11-17〜12-11）を読んでも
// dropped_total/events_lost の行は 0 —— **「欠落 0」ではなく「数えていない」**だった。
//
// ここで数えた値は、ハートビートのメタデータ `x-events-dropped` に載せて
// サーバへ送る（proto を増やさない。x-protection-mode と同じ形）。
//
// ## 値は「起動してからの累計」
//
// 差分はサーバが取る。累計にしておけば、ハートビートが 1 回落ちても欠落が
// 消えない（次の回の累計に含まれる）。agent が再起動すると 0 に戻るので、
// サーバは「前回より小さい」を再起動と読む。
//
// ★**理由の名前はサーバ側が許可リストで受ける。** メタデータは端末が決める値
// なので、知らない名前をラベルにすると系列を外から増やせる。名前を足すときは
// server/internal/ingestion/events_dropped_md.go の一覧にも足すこと。
package telemetryloss

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// 欠落の理由。サーバの許可リストと同じ綴りにすること。
const (
	// SpoolEvictedBatches は、退避バッファ（オフライン時のディスク）が上限に
	// 達して古い順に捨てたバッチ（セグメント）の数。**イベント数ではない** ——
	// セグメントの中身を読み直さずに数えるため。
	SpoolEvictedBatches = "spool_evicted_batches"
	// SpoolUnreadableBatches は、退避バッファの中で読めなくなって捨てた・脇へ
	// 退けたバッチ（record）の数。壊れた record・途中で切れた segment の残り・
	// 読めないまま先へ進めなかった segment（transport/buffer.go の
	// setAsideHeadLocked）。単位は SpoolEvictedBatches と同じくバッチ。
	SpoolUnreadableBatches = "spool_unreadable_batches"
	// SendFailedEvents は、送信にも退避にも失敗して失ったイベントの数。
	SendFailedEvents = "send_failed_events"
	// FileQueueFull は、ファイルのイベントが送信キューの飽和で落ちた数
	// （collector.EmitFile が数えている値の合計）。
	FileQueueFull = "file_queue_full"
	// ETWEventsLost は、ETW セッションが報告する EventsLost の合計（Windows）。
	ETWEventsLost = "etw_events_lost"
	// ETWRealTimeBuffersLost は、ETW の RealTimeBuffersLost の合計（Windows）。
	// 消費側が追いつかずに捨てられたバッファの数で、中のイベント数は分からない。
	ETWRealTimeBuffersLost = "etw_rt_buffers_lost"
	// EBPFRingbufFull は、Linux の eBPF プログラムがリングバッファの満杯で
	// 載せられずに捨てたイベントの数（bpf_ringbuf_reserve の失敗。全センサーの
	// 合計）。センサーと場所の内訳は端末のログ「[ebpf] リングバッファが満杯」に出る
	// （platform/linux/ringbuf_drops.go。見直し B14）。
	EBPFRingbufFull = "ebpf_ringbuf_full"
	// EBPFRecordMalformed は、eBPF のリングバッファから読めたのに、短すぎるか
	// 解析できずに捨てた記録の数（全センサーの合計。.o と Go 側の構造体の
	// 食い違いで起きる。わざと捨てる分は数えない）。センサーごとの内訳は端末の
	// ログ「[ebpf] 形の合わない記録」に出る（platform/linux/record_drops.go）。
	EBPFRecordMalformed = "ebpf_record_malformed"
)

// Reasons は既知の理由の一覧（並びはヘッダの並び）。
var Reasons = []string{
	SpoolEvictedBatches,
	SpoolUnreadableBatches,
	SendFailedEvents,
	FileQueueFull,
	ETWEventsLost,
	ETWRealTimeBuffersLost,
	EBPFRingbufFull,
	EBPFRecordMalformed,
}

var (
	counters = func() map[string]*atomic.Uint64 {
		m := make(map[string]*atomic.Uint64, len(Reasons))
		for _, r := range Reasons {
			m[r] = new(atomic.Uint64)
		}
		return m
	}()

	sourcesMu sync.RWMutex
	sources   = map[string]func() uint64{}
)

// Add は reason の欠落を n 件足す。知らない理由は捨てる（呼び出し側の綴り違いで
// 系列が増えないように。知らない名前はサーバも受けない）。
func Add(reason string, n uint64) {
	if n == 0 {
		return
	}
	if c, ok := counters[reason]; ok {
		c.Add(n)
	}
}

// RegisterSource は、自分で累計を持っている経路（ETW のセッション、ファイルの
// 送信キュー）を reason に結びつける。Snapshot のたびに呼んで、Add で足した分に
// 加える。同じ reason に 2 度登録すると後のものに替わる。
func RegisterSource(reason string, f func() uint64) {
	if _, ok := counters[reason]; !ok || f == nil {
		return
	}
	sourcesMu.Lock()
	sources[reason] = f
	sourcesMu.Unlock()
}

// Snapshot は理由ごとの累計を返す。0 の理由も含む。
func Snapshot() map[string]uint64 {
	out := make(map[string]uint64, len(Reasons))
	for _, r := range Reasons {
		out[r] = counters[r].Load()
	}
	sourcesMu.RLock()
	defer sourcesMu.RUnlock()
	for r, f := range sources {
		out[r] += f()
	}
	return out
}

// Header はハートビートのメタデータに載せる形（"理由=累計,..."）。
// 0 の理由は載せない。すべて 0 なら空文字（ヘッダごと付けない）。
//
// ★**0 を載せないのは「数えていない」と区別しないためではない。** サーバは
// この版以降の agent からはヘッダが無い回を「欠落 0」と読む。ヘッダの有無で
// 版を見分ける必要は無い（版は agent_version で分かる）。
func Header() string {
	snap := Snapshot()
	keys := make([]string, 0, len(snap))
	for k, v := range snap {
		if v > 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strconv.FormatUint(snap[k], 10))
	}
	return b.String()
}

// resetForTest は試験用。
func resetForTest() {
	for _, c := range counters {
		c.Store(0)
	}
	sourcesMu.Lock()
	sources = map[string]func() uint64{}
	sourcesMu.Unlock()
}
