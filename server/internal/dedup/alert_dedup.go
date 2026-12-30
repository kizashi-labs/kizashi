package dedup

import (
	"context"
	"crypto/md5" //nolint:gosec // G501: 重複排除のフィンガープリント用。暗号用途ではない
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/tick"
)

// AlertDeduplicator merges duplicate alerts to reduce noise.
// Two alerts are considered duplicates if they have the same title, severity,
// source, and agent_id within a dedup window.
type AlertDeduplicator struct {
	pool            *pgxpool.Pool
	windowSize      time.Duration
	techniqueWindow time.Duration // tight window for cross-engine same-technique merge
	interval        time.Duration
}

// TitleWindow / TechniqueWindow は 2 つのパスがまとめる時間幅。
//
// **通知の間引き（detection.notifyGate）がこの値をそのまま読みます。**
// 通知を「重複排除の結果に従わせる」には、群の切り方と同じ幅で切る必要が
// あり、写しを持つとどちらかだけが動きます。
const (
	TitleWindow     = 1 * time.Hour
	TechniqueWindow = 6 * time.Minute
	// SameEventWindow は同一イベントのパスが見る幅。**同じ event_id は同じ事象
	// そのもの**なので、幅は重ならない別の事象を分けるためではなく、server-detect
	// の遅れ（消費の遅延が慢性的）を待つためにある。
	SameEventWindow = 1 * time.Hour
)

func NewAlertDeduplicator(pool *pgxpool.Pool) *AlertDeduplicator {
	return &AlertDeduplicator{
		pool:       pool,
		windowSize: TitleWindow, // merge same-title alerts within 1 hour
		// techniqueWindow MUST exceed `interval`, otherwise cross-engine duplicates age out
		// of the window before a tick runs and are never merged (caught in live testing).
		// 6m window + 2m interval guarantees a tick fires while the pair is still in-window,
		// while staying tight enough that distinct later incidents are not over-merged.
		techniqueWindow: TechniqueWindow,
		interval:        2 * time.Minute,
	}
}

// Run starts the deduplication loop.
func (d *AlertDeduplicator) Run(ctx context.Context) {
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()
	slog.Info("アラート重複排除エンジン起動", "window", d.windowSize)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick.Exclusive(ctx, d.pool, alertDedupJob, d.interval, d.tick)
		}
	}
}

// alertDedupJob is the scheduler_leases key: one pass per interval, cluster-wide.
//
// **レプリカごとに走らせない。** Helm の既定では api が 2 レプリカで、この
// 重複排除はその両方で動いていた。同じ群を 2 つが同時に処理すると、
// dedup_count が二重に足され、統合先の付け替え（repointMerged）が相手の
// 統合と入れ違って回数が少なく出る（#1265 のレビューで指摘）。
// 他の周期ワーカー（heartbeat_monitor / correlation_engine など）と同じく
// scheduler_leases で窓を取った 1 つだけが走る。
//
// Run の枝に tick.Exclusive を直接書いているのは、周期ワーカーの検査
// （internal/tick/tracked_workers_test.go）が包み手の呼び出しを枝の中に
// 求めるため。exclusive_test.go が、Run がこの名前で Exclusive を呼ぶことと、
// この名前と間隔で 2 つ目が譲ることの両方を確かめる。
const alertDedupJob = "alert_dedup"

// tick is one deduplication pass. Extracted from Run so tests exercise the
// production order rather than restating it.
//
// The order is title-then-technique, unchanged. An earlier version of this fix
// also swapped them, on the reasoning that the coarser cross-engine merge
// "belongs first". Mutation testing did not support that: with the dedup_key
// filter removed (see deduplicateByTechnique) the regression tests pass in
// EITHER order, because both orders converge on the same single surviving
// alert — title-first collapses each engine's repeats and then merges the two
// survivors; technique-first merges everything at once and leaves the title
// pass nothing to do. The swap was reverted rather than kept on an argument the
// tests could not confirm.
func (d *AlertDeduplicator) tick(ctx context.Context) {
	d.deduplicate(ctx)
	d.deduplicateByTechnique(ctx)
	d.deduplicateBySameEvent(ctx)
}

// TechniqueDedupKey fingerprints a cross-engine same-technique group (a technique seen
// on one agent within the tight window), independent of the rule title.
func TechniqueDedupKey(technique, agentID string) string {
	h := md5.New() //nolint:gosec // G401: dedup fingerprint, not cryptographic
	_, _ = fmt.Fprintf(h, "tech|%s|%s",
		strings.ToLower(strings.TrimSpace(technique)), agentID)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// DedupKey generates a fingerprint for an alert.
func DedupKey(title, severity, source, agentID string) string {
	h := md5.New() //nolint:gosec // G401: アラート重複排除のキー生成。暗号用途ではない
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s",
		strings.ToLower(strings.TrimSpace(title)),
		strings.ToLower(severity),
		strings.ToLower(source),
		agentID,
	)
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (d *AlertDeduplicator) deduplicate(ctx context.Context) {
	// Find groups of similar alerts within the window
	// GROUP BY lower(title), not title.
	//
	// DedupKey() lowercases the title, and TestDedupKey_CaseInsensitiveTitle
	// asserts that it does — but the KEY is not what forms the groups; this SQL
	// is. The function's contract said case-insensitive while the grouping right
	// next to it was case-sensitive, and the test could not see the difference
	// because it only ever called the function.
	//
	// That gap became load-bearing when the `rules` table was wired into the API
	// path (P4-6). The two engines title the same detection differently in case
	// alone —
	//
	//   [SIGMA] Suspicious chmod of Executable in /tmp   (server-detect)
	//   [Sigma] Suspicious chmod of Executable in /tmp   (server-api)
	//
	// — so they landed in different groups and were never merged. Measured: with
	// severity and source already aligned, lowering the title was the last thing
	// standing between 539 alerts and the 486 baseline on a benign fleet.
	rows, err := d.pool.Query(ctx, `
        SELECT
            MIN(title) as title,
            severity,
            source,
            COALESCE(agent_id::TEXT, ''),
            COUNT(*) as cnt,
            -- The surviving alert is the earliest one, so its created_at is
            -- when the condition was first seen. This was MIN(id::TEXT), which
            -- orders v4 uuids — effectively picking at random, so the alert
            -- that survived a merge could be the newest and the group's first
            -- sighting was lost. deduplicateByTechnique below already selects
            -- deliberately; the two passes now agree that the choice matters.
            (ARRAY_AGG(id::TEXT ORDER BY created_at ASC, id ASC))[1] as keep_id,
            ARRAY_AGG(id::TEXT ORDER BY created_at) as all_ids
        FROM alerts
        WHERE status = 'open'
          AND created_at >= NOW() - $1::INTERVAL
          AND dedup_key IS NULL
        GROUP BY lower(title), severity, source, COALESCE(agent_id::TEXT, '')
        HAVING COUNT(*) > 1
        LIMIT 100`,
		fmt.Sprintf("%d seconds", int(d.windowSize.Seconds())),
	)
	if err != nil {
		tick.FailComponent(ctx, "alert_dedup", err, "重複排除クエリ失敗 (dedup_keyカラム未存在の可能性)")
		return
	}
	defer rows.Close()

	type dupGroup struct {
		title, severity, source, agentID string
		keepID                           string
		allIDs                           []string
	}
	var groups []dupGroup
	for rows.Next() {
		var g dupGroup
		var cnt int
		if err := rows.Scan(&g.title, &g.severity, &g.source, &g.agentID, &cnt, &g.keepID, &g.allIDs); err != nil {
			continue
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		tick.Fail(ctx, err, "重複アラート群の走査が途中で終わりました。今回のパスでまとめられない重複が残ります")
	}
	rows.Close()

	for _, g := range groups {
		key := DedupKey(g.title, g.severity, g.source, g.agentID)

		// Mark the kept alert with dedup_key and count
		dupIDs := make([]string, 0)
		for _, id := range g.allIDs {
			if id != g.keepID {
				dupIDs = append(dupIDs, id)
			}
		}

		// Update kept alert.
		//
		// **これが書けないと、次の周回が同じ群をもう一度まとめようと
		// します** —— 抽出は `dedup_key IS NULL` で絞るためです。
		if _, err := d.pool.Exec(ctx,
			`UPDATE alerts SET dedup_key=$1, dedup_count=COALESCE(dedup_count,0)+$2, updated_at=NOW()
             WHERE id=$3::UUID`,
			key, len(dupIDs), g.keepID,
		); err != nil {
			tick.Fail(ctx, err, "統合先アラートに重複の印を付けられませんでした",
				"title", g.title, "kept", g.keepID)
		}

		// Close duplicate alerts. See closeOutcome for why this is
		// aggregated per group rather than reported per row.
		var closed closeOutcome
		for _, dupID := range dupIDs {
			_, err := d.pool.Exec(ctx,
				`UPDATE alerts SET status='resolved', dedup_key=$1, merged_into=$2::UUID,
                 description=COALESCE(description,'') || ' [重複排除: ' || $2 || ' に統合]',
                 updated_at=NOW() WHERE id=$3::UUID`,
				key, g.keepID, dupID,
			)
			closed.add(err)
		}
		if closed.needsReporting() {
			tick.Fail(ctx, closed.last, "重複アラートを閉じられませんでした。画面には重複が並んだままです",
				"title", g.title, "failed", closed.failed, "of", closed.total)
		}
		d.repointMerged(ctx, g.keepID, dupIDs)

		if len(dupIDs) > 0 {
			slog.Info("重複アラートを統合", "title", g.title, "merged", len(dupIDs), "kept", g.keepID)
		}
	}
}

// closeOutcome is what closing one group's duplicates came to.
//
// **群ごとに1回だけ報告するための集計です。** 1件ずつ `tick.Fail` に
// 出すと、DB が応答しないときログが群の数だけ溢れます。回に落ちるのは
// 「この群を閉じ切れなかった」1つで十分です。
//
// 判定を型にしてあるのは、**通る木では `failed` が 0 のままだから**です
// —— `if closeErrs > 0` を潰す変異は、木がきれいなあいだ何も変えません。
type closeOutcome struct {
	failed int
	total  int
	last   error
}

// add records one duplicate's result.
func (o *closeOutcome) add(err error) {
	o.total++
	if err != nil {
		o.failed++
		o.last = err
	}
}

// needsReporting reports whether this group left duplicates open.
func (o closeOutcome) needsReporting() bool { return o.failed > 0 }

// deduplicateByTechnique merges CROSS-ENGINE duplicates: the API builtin Sigma engine and
// the detection-server DB rule engine often both alert on the SAME event under DIFFERENT
// titles but the SAME mitre_technique (e.g. "PsExec Remote Execution" vs "PsExec Lateral
// Movement", both T1021.002). The title-based pass cannot catch these. This pass groups
// open, not-yet-deduped alerts by (mitre_technique, agent_id) within a TIGHT window
// (techniqueWindow) so only near-simultaneous duplicates — not distinct later incidents —
// are merged. The highest-severity alert is kept; the rest are resolved and linked (rows
// retained, never deleted).
func (d *AlertDeduplicator) deduplicateByTechnique(ctx context.Context) {
	rows, err := d.pool.Query(ctx, `
        SELECT
            mitre_technique,
            COALESCE(agent_id::TEXT, ''),
            COUNT(*) AS cnt,
            COUNT(DISTINCT title) AS distinct_titles,
            (ARRAY_AGG(id::TEXT ORDER BY severity DESC, created_at ASC))[1] AS keep_id,
            ARRAY_AGG(id::TEXT) AS all_ids
        FROM alerts
        WHERE status = 'open'
          AND mitre_technique IS NOT NULL
          AND mitre_technique <> ''
          AND created_at >= NOW() - $1::INTERVAL
        GROUP BY mitre_technique, COALESCE(agent_id::TEXT, '')
        HAVING COUNT(*) > 1 AND COUNT(DISTINCT title) > 1
        LIMIT 100`,
		// This pass used to carry `AND dedup_key IS NULL`, which withheld from it
		// every alert deduplicate() had already touched.
		//
		// deduplicate() runs first and stamps a dedup_key on each group it
		// merges — including the ONE alert it keeps. Those alerts then fell
		// outside this pass. So did the survivors of this pass's OWN merges, which
		// is worse: the kept row anchors its group, so once it carried a key, a
		// duplicate arriving later had nothing to merge into.
		//
		// ⚠️ This pass was NOT dead, and an earlier revision of this comment said
		// it was. That claim came from counting `status = 'resolved'` rows — but
		// the FP-soak scorer relabels every alert to 'false_positive' when it
		// finishes, so the count read zero for a reason unrelated to dedup.
		// Counting the merge marker left in `description` instead: on a 20-agent /
		// 1.67-host-day benign soak the PRE-FIX code merged 122 alerts here with
		// the API on builtins only, and 226 with the `rules` table also loaded.
		// Removing the filter changed how the work splits between the two passes,
		// it did not switch this one on.
		//
		// The figure that matters is how many alerts an analyst is left looking
		// at, not the row count. Merged rows are resolved and RETAINED, so the
		// soak's headline number cannot see this pass at all — measure
		// `status = 'open'`, or the merge markers, and never the row total.
		//
		// The kept alert must also stay eligible for LATER duplicates: it anchors
		// the group, and excluding it would make every merge after the first one
		// stop working. Re-merging a settled group is not a risk — the alerts
		// this pass resolves leave `status = 'open'`, so a settled group is a
		// single row and fails `COUNT(*) > 1`.
		fmt.Sprintf("%d seconds", int(d.techniqueWindow.Seconds())),
	)
	if err != nil {
		tick.FailComponent(ctx, "alert_dedup", err, "technique重複排除クエリ失敗")
		return
	}
	defer rows.Close()

	type techGroup struct {
		technique, agentID, keepID string
		allIDs                     []string
	}
	var groups []techGroup
	for rows.Next() {
		var g techGroup
		var cnt, distinctTitles int
		if err := rows.Scan(&g.technique, &g.agentID, &cnt, &distinctTitles, &g.keepID, &g.allIDs); err != nil {
			continue
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		tick.Fail(ctx, err, "technique重複群の走査が途中で終わりました。今回のパスでまとめられない重複が残ります")
	}
	rows.Close()

	for _, g := range groups {
		key := TechniqueDedupKey(g.technique, g.agentID)

		dupIDs := make([]string, 0, len(g.allIDs))
		for _, id := range g.allIDs {
			if id != g.keepID {
				dupIDs = append(dupIDs, id)
			}
		}
		if len(dupIDs) == 0 {
			continue
		}

		// Keep the highest-severity alert; tag it with the technique dedup key + count.
		if _, err := d.pool.Exec(ctx,
			`UPDATE alerts SET dedup_key=$1, dedup_count=COALESCE(dedup_count,0)+$2, updated_at=NOW()
             WHERE id=$3::UUID`,
			key, len(dupIDs), g.keepID,
		); err != nil {
			tick.Fail(ctx, err, "統合先アラートに重複の印を付けられませんでした",
				"technique", g.technique, "kept", g.keepID)
		}
		// Resolve the cross-engine duplicates, linking them to the kept alert.
		var closed closeOutcome
		for _, dupID := range dupIDs {
			_, err := d.pool.Exec(ctx,
				`UPDATE alerts SET status='resolved', dedup_key=$1, merged_into=$2::UUID,
                 description=COALESCE(description,'') || ' [二重エンジン重複排除: ' || $2 || ' に統合]',
                 updated_at=NOW() WHERE id=$3::UUID`,
				key, g.keepID, dupID,
			)
			closed.add(err)
		}
		if closed.needsReporting() {
			tick.Fail(ctx, closed.last, "二重エンジンの重複アラートを閉じられませんでした。画面には重複が並んだままです",
				"technique", g.technique, "failed", closed.failed, "of", closed.total)
		}
		d.repointMerged(ctx, g.keepID, dupIDs)
		slog.Info("二重エンジン重複アラートを統合", "technique", g.technique, "merged", len(dupIDs), "kept", g.keepID)
	}
}

// SameEventDedupKey fingerprints the alerts that several rules raised on one event.
func SameEventDedupKey(agentID, eventIDs, source string) string {
	h := md5.New() //nolint:gosec // G401: dedup fingerprint, not cryptographic
	_, _ = fmt.Fprintf(h, "event|%s|%s|%s", agentID, eventIDs, source)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// deduplicateBySameEvent merges alerts that DIFFERENT rules raised on the SAME event.
//
// ★**1 つのイベントに 5 本のルールが当たると、アラートが 5 件並んでいた。**
// Windows の `WmiPrvSE.exe → powershell.exe` 1 回で、WMI 系の 5 ルール（重大度 5〜8）が
// 同時に鳴り、既存の 2 つのパスを通っても 5 件のまま残った（WIN-ENDPOINT-02 で
// 毎時 5 件。2026-10-21 実測。起動元は AWS の `AWS-GatherSoftwareInventory`）。
// title のパスはルールが違うので束ねず、technique のパスは各アラートが最初の
// 技法タグしか持たないので T1047 と T1021.006 に割れる。
//
// どちらのエンジンも `event_ids` に元のイベントの id を入れるので、それで束ねる。
// **検知は落とさない** —— 残すのは重大度がいちばん高いもの（同じなら古いもの）で、
// 他のルールの名前はその説明に書き足す。束ねた行は消さずに resolved にして
// merged_into で指す（他の 2 つのパスと同じ）。発生回数の数え方
// （store の occurrences）は event_ids で数えるので、束ねても 1 回のまま。
//
// **束ねるのは同じ source のものだけ。** 鍵が (agent_id, event_ids) だけだと、
// 同じイベントに当たった IOC 一致や挙動検知まで Sigma のアラートに吸収され、
// source で絞り込む分析者から消える（レビューの指摘）。
//
// 束ねたルールと技法は、残した行の説明の ⟦…⟧ 1 か所にまとめ、束ね直すたびに
// 書き換える（遅れて届いた重複のたびに一覧が増えていかないように）。ルール名は
// `[Sigma] …` と角かっこを含むので、区切りは別の記号にしてある。技法を
// mitre_technique 列に複数持たせる場所は無いので、ここは文字でしか残らない。
func (d *AlertDeduplicator) deduplicateBySameEvent(ctx context.Context) {
	rows, err := d.pool.Query(ctx, `
        SELECT
            COALESCE(agent_id::TEXT, ''),
            event_ids::TEXT,
            COALESCE(source, ''),
            (ARRAY_AGG(id::TEXT ORDER BY severity DESC, created_at ASC))[1] AS keep_id,
            ARRAY_AGG(id::TEXT) AS all_ids,
            -- 他のパスが先に閉じた行（同じイベント・別ルール）の名前も拾う。
            -- open の行だけを見ると、technique のパスが先に束ねたルールが
            -- 説明から消える（試験で実際に落ちた）。
            (SELECT ARRAY_AGG(DISTINCT a2.title ORDER BY a2.title) FROM alerts a2
              WHERE a2.event_ids = alerts.event_ids
                AND a2.agent_id IS NOT DISTINCT FROM alerts.agent_id
                AND a2.source IS NOT DISTINCT FROM alerts.source
                AND a2.created_at >= NOW() - $1::INTERVAL) AS titles,
            (SELECT COALESCE(ARRAY_AGG(DISTINCT a3.mitre_technique ORDER BY a3.mitre_technique)
                             FILTER (WHERE a3.mitre_technique IS NOT NULL AND a3.mitre_technique <> ''), '{}')
               FROM alerts a3
              WHERE a3.event_ids = alerts.event_ids
                AND a3.agent_id IS NOT DISTINCT FROM alerts.agent_id
                AND a3.source IS NOT DISTINCT FROM alerts.source
                AND a3.created_at >= NOW() - $1::INTERVAL) AS techniques
        FROM alerts
        WHERE status = 'open'
          AND event_ids IS NOT NULL
          AND cardinality(event_ids) > 0
          AND created_at >= NOW() - $1::INTERVAL
        GROUP BY agent_id, event_ids, source
        HAVING COUNT(*) > 1 AND COUNT(DISTINCT title) > 1
        LIMIT 100`,
		fmt.Sprintf("%d seconds", int(SameEventWindow.Seconds())),
	)
	if err != nil {
		tick.FailComponent(ctx, "alert_dedup", err, "同一イベント重複排除クエリ失敗")
		return
	}
	defer rows.Close()

	type eventGroup struct {
		agentID, eventIDs, source, keepID string
		allIDs, titles, techniques        []string
	}
	var groups []eventGroup
	for rows.Next() {
		var g eventGroup
		if err := rows.Scan(&g.agentID, &g.eventIDs, &g.source, &g.keepID, &g.allIDs, &g.titles, &g.techniques); err != nil {
			tick.Fail(ctx, err, "同一イベントの重複群を 1 つ読めませんでした。その群は今回まとめません")
			continue
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		tick.Fail(ctx, err, "同一イベントの重複群の走査が途中で終わりました。今回のパスでまとめられない重複が残ります")
	}
	rows.Close()

	for _, g := range groups {
		key := SameEventDedupKey(g.agentID, g.eventIDs, g.source)

		dupIDs := make([]string, 0, len(g.allIDs))
		for _, id := range g.allIDs {
			if id != g.keepID {
				dupIDs = append(dupIDs, id)
			}
		}
		if len(dupIDs) == 0 {
			continue
		}

		// 残す行に、同じイベントに当たったルールと技法を書く（検知の情報は落とさない）。
		// 前回書いた ⟦…⟧ は取り除いてから書き直す。
		block := " ⟦同じイベントに当たったルール: " + strings.Join(g.titles, " / ")
		if len(g.techniques) > 0 {
			block += " ／ 技法: " + strings.Join(g.techniques, ", ")
		}
		block += "⟧"
		if _, err := d.pool.Exec(ctx,
			`UPDATE alerts SET dedup_key=$1,
                 description=regexp_replace(COALESCE(description,''), ' ⟦同じイベントに当たったルール: [^⟧]*⟧', '', 'g') || $3,
                 updated_at=NOW()
             WHERE id=$2::UUID`,
			key, g.keepID, block,
		); err != nil {
			tick.Fail(ctx, err, "統合先アラートに同一イベントの印を付けられませんでした", "kept", g.keepID)
		}
		var closed closeOutcome
		for _, dupID := range dupIDs {
			_, err := d.pool.Exec(ctx,
				`UPDATE alerts SET status='resolved', dedup_key=$1, merged_into=$2::UUID,
                 description=COALESCE(description,'') || ' [同一イベント重複排除: ' || $2 || ' に統合]',
                 updated_at=NOW() WHERE id=$3::UUID`,
				key, g.keepID, dupID,
			)
			closed.add(err)
		}
		if closed.needsReporting() {
			tick.Fail(ctx, closed.last, "同じイベントの重複アラートを閉じられませんでした。画面には重複が並んだままです",
				"kept", g.keepID, "failed", closed.failed, "of", closed.total)
		}
		d.repointMerged(ctx, g.keepID, dupIDs)
		// 件数は束ねた行を数え直して入れる。足し算だと、先に別のパスが束ねた
		// 分が入らず、5 本鳴っても「3」と出る（レビューの指摘）。
		if _, err := d.pool.Exec(ctx,
			`UPDATE alerts SET dedup_count=(SELECT COUNT(*) FROM alerts m WHERE m.merged_into=$1::UUID)
             WHERE id=$1::UUID`, g.keepID,
		); err != nil {
			tick.Fail(ctx, err, "統合先アラートの件数を数え直せませんでした", "kept", g.keepID)
		}
		slog.Info("同じイベントに当たった複数ルールのアラートを統合", "merged", len(dupIDs), "kept", g.keepID, "rules", len(g.titles))
	}
}

// repointMerged moves everything previously folded into dupIDs onto keepID.
//
// **統合先は常に「いま open の最上位」を指す。** title パスの生き残り B2 が
// technique パスで古い B1 に畳まれると、B2 に畳まれていた行は B2 を指した
// ままになる。付け替えないと B1 の回数は WHERE merged_into = B1 から B2 の
// 配下を取りこぼす（#1256。停止 3 回が「2 回」と出る並びがある）。
func (d *AlertDeduplicator) repointMerged(ctx context.Context, keepID string, dupIDs []string) {
	if len(dupIDs) == 0 {
		return
	}
	if _, err := d.pool.Exec(ctx,
		`UPDATE alerts SET merged_into=$1::UUID WHERE merged_into = ANY($2::UUID[])`,
		keepID, dupIDs,
	); err != nil {
		tick.Fail(ctx, err, "統合済みアラートの付け替えに失敗しました。統合先の回数が少なく出ます",
			"kept", keepID, "merged", len(dupIDs))
	}
}
