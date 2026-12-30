package scheduler

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/store"
)

// RetroIOCHunter scans historical telemetry for matches against newly-added IOCs.
//
// The live IOCMatcher covers "new events × all IOCs" every minute, but IOCs that
// arrive later (e.g. a fresh ThreatFox sync of thousands of indicators) are never
// checked against events that already happened. RetroIOCHunter covers the other
// half — "historical events × new IOCs" — so a C2 IP or malware domain added today
// surfaces intrusions that occurred days ago.
//
// A watermark (ioc_hunt_state.last_hunted_at) records how far the IOC set has been
// hunted: each run considers only IOCs whose first_seen is newer than the watermark,
// then advances it, so runs stay bounded regardless of how large the total IOC set
// grows. The watermark stops at the last refresh of events_ioc_values_hourly, so the
// newest IOCs are hunted once more on the next pass (see retro_ioc_window.go).
type RetroIOCHunter struct {
	pool       *pgxpool.Pool
	nc         *nats.Conn
	lookback   time.Duration // how far back into event history to scan
	interval   time.Duration
	maxNewIOCs int // IOCs loaded at a time; a pass keeps loading until none are left
	maxMatches int // cap matches per scan (one field of one event type, per batch of IOCs)
	// sources は、直近の loadNewIOCs が読んだ IOC の配布元（ioc_entries.feed_hosts、
	// migration 556）。鍵は照合に使う形（ドメインとハッシュは小文字）。
	// 照合は小文字どうしで行うので、警告を書く時点で ioc_entries を値で引き直すと、
	// 大文字で格納された IOC（ハッシュなど）の配布元を取りこぼす。読んだときに控える。
	sources map[string]string
	// byTenant はテナントの IOC（段階 1、migration 564）。loadNewIOCs が埋め、hunt が
	// そのテナントの過去イベントにだけ当てる。共有の IOC は loadNewIOCs の戻り値。
	byTenant map[string]*retroIOCSet
	// next は、直近の loadNewIOCs の続きの位置。nil なら読み切った。
	next *iocCursor
	// window は今回の照合の窓の割り方（retro_ioc_window.go）。hunt が決める。
	// ゼロ値なら events で lookback を丸ごと読む。
	window retroWindow
	// refreshLookup は試験で差し替える（nil なら lastRefreshStart）。
	refreshLookup func(context.Context) (*time.Time, error)

	// notifier は通知チャンネル（台帳 P4-18）。nil なら通知しない。
	// batch は走査 1 回分の通知を溜める（alert_notify.go）。hunt が作って送る。
	notifier Notifier
	batch    *alertNotifyBatch
}

// WithNotifier は作ったアラートの通知先を設定する（台帳 P4-18）。
//
// 遡及の一致は「過去に既に侵入されていた」ことを意味しうるので、深刻度が
// チャンネルの下限に届くものは即時に知らせる。1 回の走査で大量に当たりうる
// ので、走査ごとにテナントあたり上位 retroNotifyPerPass 件＋まとめ 1 通に間引く。
func (h *RetroIOCHunter) WithNotifier(n Notifier) *RetroIOCHunter {
	h.notifier = n
	return h
}

// retroIOCSet はテナント 1 つ分の新しい IOC。
type retroIOCSet struct {
	ips, domains, hashes iocMeta
}

func (s *retroIOCSet) empty() bool {
	return len(s.ips) == 0 && len(s.domains) == 0 && len(s.hashes) == 0
}

// NewRetroIOCHunter creates a RetroIOCHunter. lookbackDays<=0 defaults to 30,
// interval<=0 defaults to 6h.
func NewRetroIOCHunter(pool *pgxpool.Pool, nc *nats.Conn, lookbackDays int, interval time.Duration) *RetroIOCHunter {
	if lookbackDays <= 0 {
		lookbackDays = 30
	}
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	return &RetroIOCHunter{
		pool:       pool,
		nc:         nc,
		lookback:   time.Duration(lookbackDays) * 24 * time.Hour,
		interval:   interval,
		maxNewIOCs: 20000,
		maxMatches: 500,
	}
}

// Run hunts once on startup, then every interval, until ctx is cancelled.
func (h *RetroIOCHunter) Run(ctx context.Context) {
	slog.Info("レトロアクティブIOCハンター起動", "lookback", h.lookback, "interval", h.interval)
	trackRun(ctx, "retro_ioc_hunter", h.hunt)
	ticker := time.NewTicker(h.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "retro_ioc_hunter", h.hunt)
		}
	}
}

// hunt performs one retroactive pass: load IOCs newer than the watermark, scan
// historical network/dns events for matches, alert, then advance the watermark.
func (h *RetroIOCHunter) hunt(ctx context.Context) {
	h.batch = newAlertNotifyBatch(h.notifier, "RetroIOCHunter", "遡及IOC照合", retroNotifyPerPass)
	defer h.batch.flush()

	watermark, ok := h.loadWatermark(ctx)
	if !ok {
		return // table missing or unreadable — skip silently (idempotent next run)
	}

	// IOC を読むより先に決める。watermark を進める上限（cutoff）が、読んだ IOC の
	// 範囲を超えないようにするため。
	window, err := h.planWindow(ctx)
	if err != nil {
		fail(ctx, err, "レトロIOCハンター: 履歴の窓を決められませんでした。このパスを見送ります")
		return
	}
	h.window = window

	// 新しい IOC を maxNewIOCs 件ずつ、無くなるまで照合する。
	//
	// 以前は 1 回に最初の 20,000 件だけを読み、watermark は最後まで進めていた。
	// 残りは一度も当てられないまま「照合済み」になっていた（フィードは一度に
	// 数万件を入れる）。
	for page := iocsAfter(watermark); ; page = *h.next {
		n, complete := h.huntPage(ctx, page)
		if n > 0 {
			slog.Warn("レトロIOCハンター: 過去のイベントにIOC一致を検出", "matches", n)
		}
		// watermark は「ここまでは照合し終えた」という宣言です。読み切れていない
		// パスで進めると、その区間は永久に未照合のまま「照合済み」になります。
		// 進めなければ次回やり直せます — 窓が広がるコストの方がはるかに安いです。
		if !complete {
			slog.Warn("レトロIOCハンター: IOC か履歴を読み切れなかったため、このパスを打ち切ります。" +
				"watermark より後の IOC は次回やり直します")
			return
		}
		if h.next == nil {
			h.advanceWatermark(ctx)
			return
		}
		// 途中まででも控える。事前集計が使えない回は 1 ページに数分かかるので、
		// 再起動のたびに最初からやり直すと終わらない。
		h.advanceWatermarkBefore(ctx, *h.next)
	}
}

// huntPage は IOC を 1 ページ読み、過去のイベントに当てる。続きの位置は h.next に
// 入る。complete=false なら、IOC か履歴を読み切れていない。
func (h *RetroIOCHunter) huntPage(ctx context.Context, after iocCursor) (matches int, complete bool) {
	ips, domains, hashes, complete := h.loadNewIOCs(ctx, after)
	tenantIOCs := 0
	for _, set := range h.byTenant {
		if !set.empty() {
			tenantIOCs++
		}
	}
	if len(ips) == 0 && len(domains) == 0 && len(hashes) == 0 && tenantIOCs == 0 {
		// 「新規IOCなし」と「IOCを読めなかった」は同じ空集合です。後者で
		// watermark を進めると、読めなかったIOCは二度と対象になりません。
		slog.Debug("レトロIOCハンター: 照合するIOCがありません", "complete", complete)
		return 0, complete
	}
	slog.Info("レトロIOCハンター: 新規IOCを履歴照合します",
		"ips", len(ips), "domains", len(domains), "hashes", len(hashes))

	// tenant が "" なら共有の IOC（全テナントのイベント）、そうでなければそのテナントの
	// IOC をそのテナントのイベントにだけ当てる（段階 1）。
	scanSet := func(tenant string, ips, domains, hashes iocMeta) {
		scan := func(eventType, field string, lower bool, iocs iocMeta) {
			n, ok := h.huntFieldInTenant(ctx, tenant, eventType, field, lower, iocs, ipDomainThreat(iocs))
			matches += n
			complete = complete && ok
		}
		scan("network", "dst_ip", false, ips)
		scan("dns", "query", true, domains)

		// Hash IOCs were previously hunted by nothing. scheduler.IOCMatcher claimed
		// to do it every minute but guarded on a process_events table that no
		// migration creates, so no hash was ever compared against a process; that
		// worker is gone. detection.IOCMatcher covers hashes on live events in
		// cmd/detection, which leaves history — the half this component exists for.
		//
		// Hashes are carried by process, file and image_load events, under the three
		// key names addHashes writes. Compared lowercased, as detection.IOCMatcher
		// does, because feeds and agents disagree on case.
		for _, eventType := range []string{"process", "file", "image_load"} {
			for _, field := range []string{"sha256", "md5", "sha1"} {
				scan(eventType, field, true, hashes)
			}
		}
	}
	scanSet("", ips, domains, hashes)
	for tenant, set := range h.byTenant {
		scanSet(tenant, set.ips, set.domains, set.hashes)
	}
	return matches, complete
}

// sourceOf は一致した値の配布元を返す（loadNewIOCs が控えたもの）。照合は
// ドメインとハッシュを小文字で行うので、小文字でも引く。
func (h *RetroIOCHunter) sourceOf(value string) string {
	if hosts, ok := h.sources[value]; ok {
		return hosts
	}
	return h.sources[strings.ToLower(value)]
}

// iocMeta carries the per-value threat level used to set alert severity.
type iocMeta map[string]int

// ipDomainThreat is a helper so huntField has a uniform lookup; the maps built in
// loadNewIOCs already carry threat levels, so this just returns them.
func ipDomainThreat(m iocMeta) iocMeta { return m }

// loadWatermark returns the current retro-hunt watermark. ok=false means the
// state table is missing/unreadable and the caller should skip this run.
func (h *RetroIOCHunter) loadWatermark(ctx context.Context) (time.Time, bool) {
	var wm time.Time
	err := h.pool.QueryRow(ctx, `SELECT last_hunted_at FROM ioc_hunt_state WHERE id = 1`).Scan(&wm)
	if err != nil {
		fail(ctx, err, "レトロIOCハンター: watermark取得をスキップ")
		return time.Time{}, false
	}
	return wm, true
}

// advanceWatermark は watermark を window.cutoff まで進める（戻しはしない）。
// 以前は終わった時点の NOW() にしていたので、照合に数分かかるあいだに登録された
// IOC が、読まれていないのに照合済みになっていた。
func (h *RetroIOCHunter) advanceWatermark(ctx context.Context) {
	h.moveWatermark(ctx, h.window.cutoff)
}

// advanceWatermarkBefore は、続きの位置 c の直前まで進める。c と同じ時刻の IOC は
// まだ残っているかもしれない（一括の取り込みは全部同じ時刻になる）ので含めない。
func (h *RetroIOCHunter) advanceWatermarkBefore(ctx context.Context, c iocCursor) {
	upTo := h.window.cutoff
	if before := c.at.Add(-time.Microsecond); upTo != nil && before.Before(*upTo) {
		upTo = &before
	}
	h.moveWatermark(ctx, upTo)
}

func (h *RetroIOCHunter) moveWatermark(ctx context.Context, upTo *time.Time) {
	//
	// cutoff が nil（事前集計の更新中か失敗）なら GREATEST は NULL を無視するので
	// 動かない。次回もう一度照合する。更新が止まり続けたときは、集計が古くなって
	// planWindow が events だけの割り方に戻るので、そこで進む。
	_, err := h.pool.Exec(ctx,
		`UPDATE ioc_hunt_state
		    SET last_hunted_at = GREATEST(last_hunted_at, $1::timestamptz), updated_at = NOW()
		  WHERE id = 1`, upTo)
	if err != nil {
		fail(ctx, err, "レトロIOCハンター: watermark前進に失敗")
	}
}

// iocCursor は IOC の並び（登録時刻、同じなら id）の中の位置。
type iocCursor struct {
	at time.Time
	id string
}

// iocsAfter は「t より後に登録された IOC の先頭」。同じ時刻のものは含まない
// （id の最大値を置く）。
func iocsAfter(t time.Time) iocCursor {
	return iocCursor{at: t, id: "ffffffff-ffff-ffff-ffff-ffffffffffff"}
}

// loadNewIOCs loads up to maxNewIOCs active IOCs that come after the cursor,
// partitioned into ip and domain value→threatLevel maps. Hash IOCs are omitted:
// the events store does not carry a file-hash field to match against.
// complete=false means the IOC set is a partial one — the caller must not treat
// this pass as having covered everything, because the watermark it would advance
// says exactly that.
func (h *RetroIOCHunter) loadNewIOCs(ctx context.Context, after iocCursor) (ips, domains, hashes iocMeta, complete bool) {
	ips = iocMeta{}
	domains = iocMeta{}
	hashes = iocMeta{}
	// Reads `type`, `is_active` and `severity` — the same three columns
	// cmd/detection's ListActiveIOCs uses for live matching.
	//
	// It used to read ioc_type, enabled and threat_level, which are the other
	// half of three duplicated pairs on this table, and the wrong half of each:
	//
	//	type      NOT NULL, CHECK (hash|ip|domain|url|email)
	//	ioc_type  nullable, unconstrained — 4 of the 6 writers never set it,
	//	          including manual adds (store/ioc.go) and the TAXII and STIX
	//	          importers
	//	is_active what store.SetActive toggles, and what live matching filters on
	//	enabled   never updated by anything after insert
	//	severity  1-10, set by every importer
	//	threat_level  defaults to 5 and is left there by every path but one
	//
	// The nullable column was the serious one. A NULL ioc_type fails the Scan
	// below, and in pgx a scan error ends the iteration — so a single manually
	// added indicator did not merely skip itself, it aborted the whole batch
	// and every IOC ordered after it went unhunted. Measured: one well-formed
	// domain IOC loaded on its own; adding one NULL-ioc_type row ahead of it by
	// first_seen dropped the load to nothing.
	//
	// The other two were quieter. Deactivating an indicator through the API
	// clears is_active, which this never consulted, so retro hunting carried on
	// alerting on it. And every retro alert took its severity from
	// threat_level's default rather than the severity the feed actually set.
	//
	// **first_seen が無ければ created_at で測る。** first_seen を書くのはフィードの
	// 取り込みだけで、手入力（IOCStore.Insert）と配布元の無い一括取り込みは NULL のまま
	// 入る（migration 202 は既定値を持たない）。first_seen だけで測ると、手で足した IOC
	// —— テナントの IOC はすべてこの経路 —— が一度も遡られなかった（Codex の指摘、#2105）。
	//
	// **共有の IOC は戻り値、テナントの IOC は h.byTenant に分ける**（段階 1、
	// migration 564）。huntField は値の集合で events を引くので、テナントの IOC を
	// 共有と混ぜるとほかのテナントの過去イベントに当たる。テナントの組は
	// huntFieldInTenant がそのテナントのイベントにだけ当てる。
	rows, err := h.pool.Query(ctx, `
		SELECT value, type, COALESCE(severity, 5), array_to_string(feed_hosts, ', '),
		       COALESCE(tenant_id::text, ''), COALESCE(first_seen, created_at), id::text
		FROM ioc_entries
		WHERE is_active = true AND (COALESCE(first_seen, created_at), id) > ($1, $2::uuid)
		ORDER BY COALESCE(first_seen, created_at), id
		LIMIT $3`,
		after.at, after.id, h.maxNewIOCs,
	)
	if err != nil {
		fail(ctx, err, "レトロIOCハンター: 新規IOCを読み込めませんでした")
		return ips, domains, hashes, false
	}
	defer rows.Close()
	h.next = nil
	loaded, last := 0, after
	h.sources = map[string]string{}
	h.byTenant = map[string]*retroIOCSet{}
	for rows.Next() {
		var value, iocType, hosts, tenant string
		var threat int
		if err := rows.Scan(&value, &iocType, &threat, &hosts, &tenant, &last.at, &last.id); err != nil {
			// pgx ends iteration on a scan error, so this is the end of the
			// batch whatever we do — say so rather than returning a silently
			// truncated IOC set as though it were complete.
			fail(ctx, err, "レトロIOCハンター: IOC行の読み取りに失敗しました。"+
				"このバッチの残りは処理されません")
			return ips, domains, hashes, false
		}
		loaded++
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := value
		tIPs, tDomains, tHashes := ips, domains, hashes
		if tenant != "" {
			set := h.byTenant[tenant]
			if set == nil {
				set = &retroIOCSet{ips: iocMeta{}, domains: iocMeta{}, hashes: iocMeta{}}
				h.byTenant[tenant] = set
			}
			tIPs, tDomains, tHashes = set.ips, set.domains, set.hashes
		}
		switch iocType {
		case "ip", "ipv4", "ipv6":
			tIPs[key] = threat
		case "domain", "hostname":
			key = strings.ToLower(value)
			tDomains[key] = threat
		case "hash", "md5", "sha1", "sha256":
			// The same vocabulary detection.IOCMatcher groups under "hash".
			key = strings.ToLower(value)
			tHashes[key] = threat
		}
		if hosts != "" {
			h.sources[key] = hosts
		}
	}
	// 途中で失敗した反復は短いIOC集合を残します。watermark を進めると、
	// 読めなかったぶんのIOCは「照合済み」になり二度と対象になりません。
	if err := rows.Err(); err != nil {
		fail(ctx, err, "レトロIOCハンター: IOC一覧の走査に失敗しました。"+
			"このパスは未完了として扱います")
		return ips, domains, hashes, false
	}
	if loaded == h.maxNewIOCs {
		h.next = &last
	}
	return ips, domains, hashes, true
}

// huntField scans historical events of eventType whose raw_data->>field matches any
// of the given IOC values, creating a deduplicated retro alert per matching event.
// Returns the number of alerts created.
// complete=false means this scan did not cover the whole window it claimed to.
func (h *RetroIOCHunter) huntField(ctx context.Context, eventType, field string, lower bool, iocs, threat iocMeta) (created int, complete bool) {
	return h.huntFieldInTenant(ctx, "", eventType, field, lower, iocs, threat)
}

// huntFieldInTenant は huntField と同じ。tenant が空でなければ、そのテナントの
// イベント（events.tenant_id、migration 468）にだけ当てる（段階 1）。
func (h *RetroIOCHunter) huntFieldInTenant(ctx context.Context, tenant, eventType, field string, lower bool, iocs, threat iocMeta) (created int, complete bool) {
	if len(iocs) == 0 {
		return 0, true
	}
	values := make([]string, 0, len(iocs))
	for v := range iocs {
		values = append(values, v)
	}

	// Match historical events against the new-IOC value set. `lower` mirrors the
	// lowercased keys the caller built — domains and hashes are folded, dst_ip is
	// compared as-is.
	w := h.window
	if w.start.IsZero() {
		w = retroWindow{start: time.Now().Add(-h.lookback)}
	}
	ranges, err := h.rangesFor(ctx, w, tenant, eventType, field, values)
	if err != nil {
		fail(ctx, err, "レトロIOCハンター: 事前集計を引けませんでした。このパスは未完了として扱います",
			"event_type", eventType, "field", field)
		return 0, false
	}
	// 新しい範囲から読み、一致が上限に届いたら止める（窓を 1 回で読んで
	// ORDER BY time DESC LIMIT するのと同じ順番・同じ件数）。
	remaining := h.maxMatches
	for _, r := range ranges {
		if remaining <= 0 {
			break
		}
		n, matched, ok := h.huntRange(ctx, r, remaining, tenant, eventType, field, lower, values, threat)
		created += n
		remaining -= matched
		if !ok {
			return created, false
		}
	}
	return created, true
}

// huntRange は events の 1 つの範囲を照合する。matched は一致したイベントの数
// （既にアラートがあったものも含む）。
func (h *RetroIOCHunter) huntRange(ctx context.Context, r timeRange, limit int, tenant, eventType, field string, lower bool, values []string, threat iocMeta) (created, matchedRows int, complete bool) {
	expr := "raw_data->>'" + field + "'"
	if lower {
		expr = "LOWER(" + expr + ")"
	}
	// NB: the events hypertable's identifier column is event_id (there is no `id`).
	q := fmt.Sprintf(`
		SELECT event_id::text, agent_id::text, %s AS matched, time
		FROM events
		WHERE event_type = $1
		  AND time >= $2::timestamptz
		  AND ($6::timestamptz IS NULL OR time < $6::timestamptz)
		  AND %s = ANY($3::text[])
		  -- tenant_id が NULL のイベント（migration 468 より前に書かれたもの）は既定テナントの
		  -- もの。events ビュー（migration 469）と同じ読み替えをしないと、既定テナントの IOC が
		  -- 古いイベントを取りこぼしたまま watermark が進む（Codex の指摘、#2105）。
		  AND ($5::text = '' OR COALESCE(tenant_id, '`+store.DefaultTenantID+`'::uuid) = NULLIF($5::text, '')::uuid)
		ORDER BY time DESC
		LIMIT $4`, expr, expr)

	// **毎回パラメータの値で計画させる（QueryExecModeExec＝名無しの文）。**
	// 既定の文キャッシュでは、同じ接続で 6 回目以降に PostgreSQL が汎用計画へ
	// 切り替えうる。汎用計画では $3 が定数にならないので、`= ANY($3)` は
	// ハッシュで引けず、行ごとに IOC 数千件を頭から比べる線形探索になる。
	//
	// 検証 EC2 の実測（2026-12-15、IP の IOC 4,000 件・network イベント）:
	//
	//	1 日窓   汎用計画 3,102 ms ／ 値で計画 52 ms（どちらも同じ 19,829 バッファ、すべて hit）
	//	30 日窓  値で計画 68 秒（うち I/O の読み 65 秒）
	//	         pg_stat_statements の累積（12-08〜）はこの文 17 回・平均 329 秒・最大 1,053 秒
	//
	// `IN (SELECT unnest($3))` に書き換える案は駄目だった。汎用計画では unnest の
	// 行数を 10 と見積もり、入れ子ループで 1 日窓に 25 秒かかった。
	//
	// 残る 68 秒は heap の読み（30 日分の network イベントが heap 全体に散っている）
	// で、読む範囲そのものを事前集計で絞って減らす（retro_ioc_window.go）。
	rows, err := h.pool.Query(ctx, q, pgx.QueryExecModeExec, eventType,
		r.from, values, limit, tenant, r.to)
	if err != nil {
		fail(ctx, err, "レトロIOCハンター: 履歴スキャン失敗", "event_type", eventType)
		return 0, matchedRows, false
	}
	defer rows.Close()

	for rows.Next() {
		matchedRows++
		var eventID, agentID, matched string
		var ts time.Time
		if rows.Scan(&eventID, &agentID, &matched, &ts) != nil {
			continue
		}
		sev := threat[matched]
		if eventType == "dns" {
			// domain keys are lowercased
			sev = threat[strings.ToLower(matched)]
		}
		ok, err := h.createRetroAlert(ctx, eventID, agentID, eventType, field, matched, ts, sev)
		if err != nil {
			// 重複確認が読めないまま進めると、同じ過去イベントのアラートを
			// 重複して作る（P4-23）。このパスを未完了にすれば watermark は
			// 進まず、次回やり直す。
			fail(ctx, err, "レトロIOCハンター: アラートの重複確認か書き込みに失敗しました。このパスは未完了として扱います",
				"event_type", eventType, "field", field)
			return created, matchedRows, false
		}
		if ok {
			created++
		}
	}
	// 切り詰められた履歴スキャンは「一致なし」と見分けがつきません。
	// この状態で watermark を進めると、走査できなかった区間は
	// 二度と照合されません。
	if err := rows.Err(); err != nil {
		fail(ctx, err, "レトロIOCハンター: 履歴の走査が途中で終わりました。"+
			"このパスは未完了として扱います", "event_type", eventType, "field", field)
		return created, matchedRows, false
	}
	return created, matchedRows, true
}

// createRetroAlert inserts a deduplicated retro-hunt alert. Dedup keys on the
// historical event id, so re-runs (or the live matcher) do not double-alert the
// same event. Returns true when a new alert row was written; error only when the
// dedup check itself could not be read (the caller stops the pass).
func (h *RetroIOCHunter) createRetroAlert(ctx context.Context, eventID, agentID, eventType, field, value string, occurredAt time.Time, threat int) (bool, error) {
	var existing int
	if err := h.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM alerts WHERE description LIKE $1`,
		"%"+eventID+"%",
	).Scan(&existing); err != nil {
		return false, fmt.Errorf("重複確認を読めません: %w", err)
	}
	if existing > 0 {
		return false, nil
	}

	// alerts.severity is CHECK (1..10) and ioc_entries.severity uses the same
	// scale. This used to clamp at 5, so a retro hit on a critical indicator
	// could not produce an alert above the middle of the range.
	severity := threat
	if severity < 1 {
		severity = 3
	}
	if severity > 10 {
		severity = 10
	}

	title := fmt.Sprintf("[RETRO] 過去のIOC一致: %s に %s へのアクセス", eventType, value)
	desc := fmt.Sprintf(
		"レトロアクティブ照合: %s イベント(%s=%s)が新規登録IOCと一致しました。"+
			"発生時刻: %s\n\nイベントID: %s",
		eventType, field, value, occurredAt.Format("2006-01-02 15:04:05 MST"), eventID)
	// 出どころ（配布元）。リアルタイムの検知（detection.iocSourceNote）と同じく、
	// 配布元の無い IOC（手入力）には何も添えない。
	if hosts := h.sourceOf(value); hosts != "" {
		desc += "\n出どころ: " + hosts
	}

	// テナントも返させる: 通知はアラートと同じテナントのチャンネルにだけ送り、
	// 間引きのまとめもテナントごとに作るため（alert_notify.go）。
	var alertID, tenantID string
	var err error
	if agentID != "" && agentID != "00000000-0000-0000-0000-000000000000" {
		err = h.pool.QueryRow(ctx,
			`INSERT INTO alerts (rule_key, id, title, severity, status, agent_id, description, source, created_at, tenant_id)
			 VALUES ('detector:retro_ioc', gen_random_uuid(), $1, $2, 'open', $3::uuid, $4, 'retro_ioc', NOW(), `+store.AlertTenantFromAgentSQL("$3::uuid")+`)
			 RETURNING id::text, COALESCE(tenant_id::text, '')`,
			title, severity, agentID, desc,
		).Scan(&alertID, &tenantID)
	} else {
		err = h.pool.QueryRow(ctx,
			`INSERT INTO alerts (rule_key, id, title, severity, status, description, source, created_at)
			 VALUES ('detector:retro_ioc', gen_random_uuid(), $1, $2, 'open', $3, 'retro_ioc', NOW())
			 RETURNING id::text, COALESCE(tenant_id::text, '')`,
			title, severity, desc,
		).Scan(&alertID, &tenantID)
	}
	if err != nil {
		// 書けなかったアラートは、以前は記録だけして次へ進み、watermark が
		// 進んで二度と作られなかった。呼び手がパスを未完了にして次回やり直す。
		return false, fmt.Errorf("レトロIOCアラートを書けません（%s）: %w", title, err)
	}
	slog.Info("レトロIOCアラートを作成", "alert_id", alertID, "value", value, "event_type", eventType)

	if h.nc != nil {
		_ = h.nc.Publish("alerts.new", []byte(fmt.Sprintf(
			`{"alert_id":%q,"agent_id":%q,"title":%q,"severity":%d}`,
			alertID, agentID, title, severity)))
	}
	h.batch.add(retroAlertNotification(alertID, tenantID, title, severity, "遡及IOC照合", desc))
	return true, nil
}

// retroAlertNotification は遡及のアラート 1 件分の通知を組む（retro_ioc・retro_rule 共通）。
func retroAlertNotification(alertID, tenantID, title string, severity int, rule, desc string) *notification.AlertNotification {
	return &notification.AlertNotification{
		AlertID:  alertID,
		TenantID: tenantID,
		Title:    title,
		Severity: severity,
		Status:   "open",
		RuleName: rule,
		Summary:  desc,
	}
}
