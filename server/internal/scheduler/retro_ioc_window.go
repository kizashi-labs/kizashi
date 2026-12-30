package scheduler

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/edr-platform/server/internal/behavioral"
)

// 遡及の IOC 照合が、30 日ぶんの events を毎回読み直さないための窓の割り方。
//
// events_ioc_values_hourly（migration 619）に「どの 1 時間にどの値が出たか」が
// 入っている。先にそこを引き、IOC の値が出た 1 時間だけ events を読む。
// 実体化されていない両端（窓の先頭の端数と、直近の数時間）は今までどおり
// events から読む。**一致の判定は必ず events でやる**ので、集計は絞り込みにしか
// 使っていない。
//
// ★**遅れて届いたイベント**: オフラインだった端末は、溜めたイベントを元の時刻で
// 送ってくる。既に実体化されたバケットへ入った分は、次の refresh（1 時間ごと）まで
// 集計に出ない。その間に照合して watermark を進めると、その IOC は二度と
// 当てられない。
//
// なので watermark は「直近の refresh が**始まった時刻**」までしか進めない
// （hunterCutoff）。refresh より前に登録された IOC なら、登録より前に届いた
// イベントは全部その refresh が拾っている。登録より後に届くイベントは
// 実時間の照合（detection.IOCMatcher）の受け持ち。refresh より新しい IOC は
// 今回も当てたうえで、次の回にもう一度当てる（アラートはイベント ID で重複しない）。

// retroWatermarkMargin は、refresh や照合の開始と同時に走っていた
// トランザクション（開始時刻の NOW() を first_seen に書き、後からコミットする
// フィードの取り込みなど）を取りこぼさないための余裕。
const retroWatermarkMargin = 5 * time.Minute

// retroValueMaxLen は集計が持つ値の長さ（migration 619 の left(…, 255)）。
const retroValueMaxLen = 255

// retroWindow は 1 回の照合で使う窓。
type retroWindow struct {
	start time.Time
	// useCAGG が false なら events で窓を丸ごと読む。
	useCAGG bool
	// [headEnd, liveFrom) を集計で絞る。
	headEnd, liveFrom time.Time
	// cutoff まで watermark を進めてよい。nil なら進めない。
	cutoff *time.Time
}

// timeRange は [from, to)。to が nil なら上限なし。
type timeRange struct {
	from time.Time
	to   *time.Time
}

// planWindow は窓の割り方と、watermark を進めてよい上限を決める。
// 時刻は DB の時計で測る（first_seen・watermark・refresh の時刻と比べるため）。
func (h *RetroIOCHunter) planWindow(ctx context.Context) (retroWindow, error) {
	var now time.Time
	var newest, oldest *time.Time
	if err := h.pool.QueryRow(ctx, `
		/* retro_ioc: events_ioc_values_hourly の実体化の端 */
		SELECT NOW(), max(bucket) + INTERVAL '1 hour', min(bucket) FROM events_ioc_values_hourly`,
	).Scan(&now, &newest, &oldest); err != nil {
		return retroWindow{}, fmt.Errorf("events_ioc_values_hourly の端を読めませんでした: %w", err)
	}
	w := retroWindow{start: now.Add(-h.lookback)}
	w.headEnd, w.liveFrom, w.useCAGG = behavioral.SplitHourlyWindow(newest, oldest, now, w.start)
	if !w.useCAGG {
		cutoff := now.Add(-retroWatermarkMargin)
		w.cutoff = &cutoff
		return w, nil
	}

	lookup := h.lastRefreshStart
	if h.refreshLookup != nil {
		lookup = h.refreshLookup
	}
	refreshed, err := lookup(ctx)
	if err != nil {
		return retroWindow{}, err
	}
	if refreshed != nil {
		cutoff := hunterCutoff(now, *refreshed)
		w.cutoff = &cutoff
	}
	return w, nil
}

// lastRefreshStart は、直近の refresh が始まった時刻。成功で終わっているときだけ
// 返す。走行中・失敗のときは開始時刻が当てにならないので nil（呼び手は watermark を
// 進めず、次回やり直す）。
func (h *RetroIOCHunter) lastRefreshStart(ctx context.Context) (*time.Time, error) {
	var refreshed time.Time
	err := h.pool.QueryRow(ctx, `
		SELECT s.last_run_started_at
		FROM timescaledb_information.jobs j
		JOIN timescaledb_information.job_stats s USING (job_id)
		WHERE j.proc_name = 'policy_refresh_continuous_aggregate'
		  AND j.hypertable_name = 'events_ioc_values_hourly'
		  AND s.last_run_status = 'Success'
		  AND s.last_successful_finish >= s.last_run_started_at`,
	).Scan(&refreshed)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("events_ioc_values_hourly の更新時刻を読めませんでした: %w", err)
	}
	return &refreshed, nil
}

// hunterCutoff は、照合の開始と refresh の開始の早い方から余裕を引いた時刻。
func hunterCutoff(now, refreshed time.Time) time.Time {
	if refreshed.After(now) {
		refreshed = now
	}
	return refreshed.Add(-retroWatermarkMargin)
}

// rangesFor は、events を読む範囲を新しい順に返す。
func (h *RetroIOCHunter) rangesFor(ctx context.Context, w retroWindow, tenant, eventType, field string, values []string) ([]timeRange, error) {
	if !w.useCAGG {
		return []timeRange{{from: w.start}}, nil
	}
	column, ok := retroValueColumn[field]
	if !ok {
		return nil, fmt.Errorf("事前集計に無い項目です: %s", field)
	}
	keys := make([]string, 0, len(values))
	for _, v := range values {
		if r := []rune(v); len(r) > retroValueMaxLen {
			v = string(r[:retroValueMaxLen])
		}
		keys = append(keys, v)
	}
	// 値で計画させる理由は huntFieldInTenant と同じ。
	rows, err := h.pool.Query(ctx, `
		SELECT DISTINCT bucket
		FROM events_ioc_values_hourly
		WHERE bucket >= $1 AND bucket < $2
		  AND event_type = $3
		  AND `+column+` = ANY($4::text[])
		  AND ($5::text = '' OR tenant_id = NULLIF($5::text, '')::uuid)
		ORDER BY bucket DESC`,
		pgx.QueryExecModeExec, w.headEnd, w.liveFrom, eventType, keys, tenant)
	if err != nil {
		return nil, err
	}
	buckets, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return nil, err
	}
	return mergeRanges(w, buckets), nil
}

// retroValueColumn は raw_data の項目が入っている集計の列。
var retroValueColumn = map[string]string{
	"dst_ip": "value",
	"query":  "value",
	"sha256": "sha256",
	"md5":    "md5",
	"sha1":   "sha1",
}

// mergeRanges は、未実体化の尻尾・当たった 1 時間・先頭の端数を、隣どうしを
// つないで新しい順に並べる。buckets は新しい順。
func mergeRanges(w retroWindow, buckets []time.Time) []timeRange {
	out := []timeRange{{from: w.liveFrom}}
	add := func(from, to time.Time) {
		if last := &out[len(out)-1]; last.from.Equal(to) {
			last.from = from
			return
		}
		out = append(out, timeRange{from: from, to: &to})
	}
	for _, b := range buckets {
		add(b, b.Add(time.Hour))
	}
	if w.start.Before(w.headEnd) {
		add(w.start, w.headEnd)
	}
	return out
}
