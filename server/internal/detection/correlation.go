package detection

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/tick"

	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/store"
)

// maxLinkedAlertsPerRun bounds how many constituent alerts a single correlation
// run links into one incident, so a pathologically noisy agent can't produce an
// unbounded batch of INSERTs. LinkAlerts is idempotent, so alerts beyond the cap
// in one run are simply linked on a later run if still in-window.
const maxLinkedAlertsPerRun = 500

// maxLinkedAlertsPerIncident bounds the TOTAL number of alerts one correlation
// case accumulates over its whole lifetime. maxLinkedAlertsPerRun only bounds a
// single run: an active case is refreshed every 5 minutes and stays active for as
// long as its agent keeps firing, so the union of per-run batches grows without
// limit (85,265 links on one production incident, which made the incident detail
// API unusable). Linked alerts exist for analyst drill-down and their marginal
// value collapses long before this cap; the true volume is still carried by the
// incident title/description and by correlation_groups.alert_count.
const maxLinkedAlertsPerIncident = 1000

// defaultCaseMaxAge — 1 つの相関ケースを再利用し続ける上限。
//
// ★**再利用の鍵は「窓」ではなく「まだ開いているか」です。**
//
// 以前はケースの再利用条件が `last_seen_at > NOW() - window`（既定 1 時間）
// でした。**インシデントの寿命は無期限なのに、再利用できる期間は 1 時間**
// だったので、1 時間以上の間が空くと、**前のインシデントがまだ open のまま
// 同じ端末・同じ状態で 2 件目が立ちます。**
//
// 検証EC2 の実測 (2026-11-19):
//
//	ip-10-0-0-10      226 件が同時に open（うち重大度 9-10 が 181）
//	ip-10-0-0-11      179 件（159）
//	WIN-ENDPOINT-02    178 件（123）
//	correlation_groups 1 端末で 229 本（2026-07-06 以降）
//
// 生成は約 10 件/日、うち 7〜8 件が重大度 9-10。`StaleIncidentCloser` は
// 重大度 9-10 をわざと閉じないので（重大事案を見えなくしないため）、
// **この経路で立った分は自動では永久に減りません** —— 累計で閉じられた
// 重大度 9-10 は 1 件だけでした。
//
// そこで再利用の条件から「窓の内」を外し、**開いている限り吸収する**ように
// します。ただし無期限に 1 件へ吸わせると、ケースが際限なく肥大して
// 「いつ始まった事案か」が意味を失うので、ケースの**生成からの経過**に
// 上限を置き、超えたら新しく立て直します。
//
// 7 日にしたのは、人が 1 件として読み通せる単位で、アラートの紐付け上限
// (maxLinkedAlertsPerIncident = 1000) に達するまでの時間ともおおむね釣り合う
// ためです。`CORRELATION_CASE_MAX_AGE_DAYS` で変えられます。
const defaultCaseMaxAge = 7 * 24 * time.Hour

// IncidentCreator is the minimal interface CorrelationEngine needs to
// materialise correlated agent activity as incidents and link the constituent
// alerts for analyst drill-down.
type IncidentCreator interface {
	// CreateCorrelationIncident creates an incident summarising an agent's
	// correlated activity (the set of MITRE techniques it triggered within the
	// window) and returns the new incident ID.
	CreateCorrelationIncident(ctx context.Context, agentID string, signals []TechniqueSignal, alertCount int) (string, error)
	// LinkAlerts attaches the given alert IDs to an incident. Idempotent.
	LinkAlerts(ctx context.Context, incidentID string, alertIDs []string) error
	// EscalateCorrelationIncident raises an existing case's title and severity to
	// match broader activity. **引き上げるだけで、下げない。**
	//
	// ★**再利用を延ばすと、これが無いと重大度が据え置かれます。**
	//
	// 以前は窓ごとに新しいインシデントが立っていたので、後から来た多段攻撃は
	// **それ自身の重大度 9-10 のインシデント**になっていました。開いている限り
	// 吸収するようにすると、同じ活動が**重大度 7 の「反復アラート」のまま**に
	// なります（ケースは立てたときの窓の内容で重大度が決まるので）。
	//
	// **積み上がりを直すために、重大事案の信号を消しては本末転倒です。**
	// 吸収のたびに今の窓の内容で測り直し、**いまより高いときだけ**題名と
	// 重大度を引き上げます。
	EscalateCorrelationIncident(ctx context.Context, incidentID, agentID string,
		signals []TechniqueSignal, alertCount int) error
}

// CorrelationEngine periodically scans alerts and bundles each agent's correlated
// activity within the window into a single incident "case". Unlike a per-technique
// grouping, one incident covers all the techniques an agent triggered in the
// window, so a multi-stage attack (execution → injection → credential access →
// lateral movement) surfaces as ONE correlated case rather than N fragments. The
// constituent alerts are linked into the incident for drill-down, and an active
// case absorbs new alerts instead of spawning a fresh incident every window.
type CorrelationEngine struct {
	pool          *pgxpool.Pool
	incidentStore IncidentCreator
	threshold     int
	window        time.Duration
	// caseMaxAge はケースを再利用し続ける上限（defaultCaseMaxAge 参照）。
	// **window とは別の軸です** —— window は「どのアラートを 1 つの活動と
	// 見るか」、caseMaxAge は「どこまで同じ事案として束ねるか」。
	caseMaxAge time.Duration
}

// NewCorrelationEngine returns a new CorrelationEngine with default settings
// (threshold=3, window=1 hour).
func NewCorrelationEngine(pool *pgxpool.Pool, ic IncidentCreator) *CorrelationEngine {
	return &CorrelationEngine{
		pool:          pool,
		incidentStore: ic,
		threshold:     3,
		window:        1 * time.Hour,
		caseMaxAge:    defaultCaseMaxAge,
	}
}

// NewCorrelationEngineWithConfig creates a CorrelationEngine with explicit threshold and window.
// threshold: minimum alert count to create an incident (must be >= 1).
// window: time window to look back (must be > 0).
func NewCorrelationEngineWithConfig(pool *pgxpool.Pool, ic IncidentCreator, threshold int, window time.Duration) *CorrelationEngine {
	if threshold < 1 {
		threshold = 3
	}
	if window <= 0 {
		window = time.Hour
	}
	return &CorrelationEngine{
		pool:          pool,
		incidentStore: ic,
		threshold:     threshold,
		window:        window,
		caseMaxAge:    defaultCaseMaxAge,
	}
}

// SetCaseMaxAge overrides how long one correlation case keeps absorbing
// (defaultCaseMaxAge 参照). 0 以下なら既定に戻します。
//
// **既定を「無期限」にはしていません。** 設定しないと効かない上限は、
// 設定し忘れと区別がつきません（`StaleIncidentCloser` と同じ考え方）。
func (ce *CorrelationEngine) SetCaseMaxAge(d time.Duration) {
	if d <= 0 {
		d = defaultCaseMaxAge
	}
	ce.caseMaxAge = d
}

// Run executes the correlation check every 5 minutes until ctx is cancelled.
func (ce *CorrelationEngine) Run(ctx context.Context) {
	// **窓の長さは ticker と同じ変数から渡す。** 2 か所に数字を書くと、
	// 片方だけ直したときに「毎回弾かれる」か「二重に走る」が静かに起きる。
	const every = 5 * time.Minute

	// Run once on startup
	tick.Exclusive(ctx, ce.pool, "correlation_engine", every, ce.runOnce)

	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick.Exclusive(ctx, ce.pool, "correlation_engine", every, ce.runOnce)
		}
	}
}

// agentActivity holds one agent's correlated activity within the window: the
// distinct MITRE techniques it triggered, the constituent alert IDs and the total
// alert count.
type agentActivity struct {
	agentID    string
	techniques []string
	// signals は技術ごとの最大の重大度（重大度の式の入力。P4-31）。
	signals  []TechniqueSignal
	alertIDs []string
	count    int
}

func (ce *CorrelationEngine) runOnce(ctx context.Context) {
	// Per agent, collect the distinct MITRE techniques and the alert IDs seen in
	// the window. An agent qualifies for a correlation case when it has at least
	// `threshold` technique-bearing alerts — this fires both on a single repeated
	// technique AND on a multi-technique kill chain (which per-technique grouping
	// would have split into separate incidents).
	// The `~ '^T[0-9]'` filter keeps real ATT&CK technique IDs (T1059, T1059.001)
	// and drops non-technique tags that leak into mitre_technique (tactic IDs like
	// TA0000, framework tags like "attack.execution"), so a correlated case lists
	// only genuine techniques.
	//
	// ★**人が片付けたアラートだけから、インシデントを作り直さない。**
	//
	// 以前は状態を見ていなかったので、人がインシデントと構成アラートを閉じても、
	// 窓に残っている間は 5 分後の走行が同じアラートから次を立てていた（実測
	// 2026-12-31、検証 EC2: 02:22Z に閉じ、02:27Z に同じ端末で再作成。その時点の
	// 構成アラートは全部 false_positive か resolved）。状態ごとの扱い:
	//
	//	false_positive      数えない・紐付けない。人が「起きていない」と判定した
	//	                    ものなので、件数・技術・重大度のどれの根拠にもならない
	//	resolved            数えるが、**それだけでは立てない**。本物だったものを
	//	                    片付けた印なので、その後に続きが来たら鎖の前段として要る
	//	                    （外すと、段ごとに解決した多段攻撃が閾値に届かない）
	//	auto_resolved       従来どおり。仕組みが閉じただけで人は見ていないので、
	//	                    これだけの活動でも人に見せる
	//
	// つまり「誤検知を除いて閾値以上」かつ「人がまだ片付けていないものが 1 件以上」。
	//
	// 重複排除の写し（merged_into）は作られてすぐ resolved になるので、写し自身の
	// 状態では判断せず、**統合先の状態に従う**。従わないと、代表を誤検知にしても
	// 写しが件数に残り、逆に代表が未対応でも写しは「解決済み」に見える。写しを
	// 人が開き直した場合（Active）は、その行自身の状態を使う。
	rows, err := ce.pool.Query(ctx, `
		SELECT a.agent_id::text,
		       array_agg(DISTINCT a.mitre_technique) AS techniques,
		       array_agg(a.id::text ORDER BY a.created_at DESC) AS alert_ids,
		       COUNT(*) AS cnt,
		       -- 技術ごとの重大度（重大度の式の入力。P4-31）。DISTINCT なので
		       -- 行数は「技術 × 重大度の種類」で、アラートの件数に比例しない。
		       array_agg(DISTINCT a.mitre_technique || ':' || COALESCE(a.severity, 0)::text) AS tech_sev
		FROM alerts a
		LEFT JOIN alerts root
		       ON root.id = a.merged_into
		      AND a.status NOT IN (`+alertstatus.ActiveSQL+`)
		WHERE a.created_at > NOW() - $1::interval
		  AND a.status <> `+alertstatus.FalsePositiveSQL+`
		  AND root.status IS DISTINCT FROM `+alertstatus.FalsePositiveSQL+`
		  AND a.mitre_technique ~ '^T[0-9]'
		  -- 端末のテナントのアラートだけを束ねる（段階 0）。インシデントは端末の
		  -- テナントに作る（CreateCorrelationIncident）ので、段階 0 より前に既定
		  -- テナントへ入った同じ端末のアラートを混ぜると、テナントをまたいだ
		  -- 紐付けになる（Codex の指摘、#2095）。
		  AND a.tenant_id = `+store.AlertTenantFromAgentSQL("a.agent_id")+`
		GROUP BY a.agent_id
		HAVING COUNT(*) >= $2
		   AND COUNT(*) FILTER (
		         WHERE COALESCE(root.status, a.status) IN (`+alertstatus.AwaitingHumanSQL+`)) > 0
	`, ce.window.String(), ce.threshold)
	if err != nil {
		tick.FailComponent(ctx, "correlation", err, "CorrelationEngine: クエリエラー (無視します)")
		return
	}
	defer rows.Close()

	var activity []agentActivity
	for rows.Next() {
		var a agentActivity
		var techSev []string
		if err := rows.Scan(&a.agentID, &a.techniques, &a.alertIDs, &a.count, &techSev); err != nil {
			tick.Fail(ctx, err, "CorrelationEngine: 行スキャンエラー")
			continue
		}
		a.techniques = sortedNonEmpty(a.techniques)
		a.signals = MergeTechniqueSignals(techSev)
		// Bound the alert-link batch per run; LinkAlerts is idempotent so any
		// overflow links on a later run while still in-window.
		if len(a.alertIDs) > maxLinkedAlertsPerRun {
			a.alertIDs = a.alertIDs[:maxLinkedAlertsPerRun]
		}
		activity = append(activity, a)
	}
	if err := rows.Err(); err != nil {
		tick.Fail(ctx, err, "CorrelationEngine: 行イテレーションエラー")
	}

	for _, a := range activity {
		ce.upsertCase(ctx, a)
	}
}

// upsertCase attaches the agent's activity to its active correlation case,
// creating a new incident if none is active within the window. Either way the
// constituent alerts are linked for drill-down.
func (ce *CorrelationEngine) upsertCase(ctx context.Context, a agentActivity) {
	// Find this agent's active case: an agent-level correlation group (sentinel
	// technique '*') whose incident is still open/investigating.
	//
	// ★**「窓の内に最後に見た」では絞りません。** 以前はここが
	// `cg.last_seen_at > NOW() - window`（既定 1 時間）で、**まだ開いている
	// インシデントが在るのに窓を跨いだだけで 2 件目を立てていました**
	// （実測で 1 端末に 226 件が同時に open。defaultCaseMaxAge 参照）。
	//
	// 絞るのは**ケースの生成からの経過**（caseMaxAge）です。開いている限り
	// 吸収し、古くなりすぎたケースだけ新しく立て直します。
	var caseID, incidentID string
	err := ce.pool.QueryRow(ctx, `
		SELECT cg.id::text, cg.incident_id::text
		FROM correlation_groups cg
		JOIN incidents i ON i.id = cg.incident_id
		WHERE cg.agent_id       = $1
		  AND cg.mitre_technique = '*'
		  AND cg.incident_id    IS NOT NULL
		  -- 端末のテナントのインシデントだけを再利用する（段階 0）。段階 0 より前に
		  -- 既定テナントに作られたケースへ、端末のテナントのアラートを紐付けない。
		  -- correlation_groups.agent_id は text なので ::uuid にせず text で比べる
		  -- （uuid でない値が 1 行でもあると照合ごと 22P02 で落ちる）。
		  AND i.tenant_id = COALESCE(
		        (SELECT ag.tenant_id FROM agents ag WHERE ag.id::text = cg.agent_id),
		        `+store.TenantColumnDefaultSQL+`)
		  AND cg.first_seen_at   > NOW() - $2::interval
		  AND i.status NOT IN (`+alertstatus.IncidentClosedSQL+`)
		ORDER BY cg.last_seen_at DESC
		LIMIT 1
	`, a.agentID, ce.caseMaxAge.String()).Scan(&caseID, &incidentID)

	switch {
	case err == nil:
		// Active case exists: refresh its last-seen + count so it stays alive and
		// absorbs the new alerts, instead of opening a duplicate incident.
		if _, e := ce.pool.Exec(ctx, `
			UPDATE correlation_groups
			SET last_seen_at = NOW(), alert_count = $2
			WHERE id = $1::uuid
		`, caseID, a.count); e != nil {
			slog.Warn("CorrelationEngine: ケース更新に失敗しました", "case_id", caseID, "error", e)
		}
		// ★**インシデント側の updated_at も進めます。**
		//
		// `StaleIncidentCloser` は経過を `incidents.updated_at` で測ります
		// （「触られた記録があるものは触られてからの時間で数える」）。
		// 吸収はこのインシデントが**いま動いている**という事実なので、
		// 進めないと、活動が続いているケースが「誰も触っていない」として
		// 自動的に閉じられます。**以前は窓ごとに新しいインシデントが立って
		// いたので、この経路は存在しませんでした** —— 再利用を延ばすと
		// 初めて効きます。
		//
		// 画面にも効きます。吸収しても updated_at が動かないと、一覧で
		// 「最後の更新」が作成時刻のまま止まり、**活動中のケースが
		// 古い順に沈みます。**
		if _, e := ce.pool.Exec(ctx,
			`UPDATE incidents SET updated_at = NOW() WHERE id = $1::uuid`, incidentID,
		); e != nil {
			slog.Warn("CorrelationEngine: インシデントの更新時刻を進められませんでした",
				"incident_id", incidentID, "error", e)
		}
		// ★**今の窓の内容で測り直し、高いときだけ引き上げる。**
		// これが無いと、窓を跨いで来た多段攻撃が重大度 7 のケースに
		// 吸い込まれて、**重大事案の信号が消えます**（IncidentCreator の
		// EscalateCorrelationIncident の注記を参照）。
		if e := ce.incidentStore.EscalateCorrelationIncident(
			ctx, incidentID, a.agentID, a.signals, a.count,
		); e != nil {
			// **部品の失敗として刻みます。** ここを黙って落とすと、
			// 「引き上げられなかった」が「引き上げる必要が無かった」と
			// 同じ見え方になります。
			tick.FailComponent(ctx, "correlation", e,
				"CorrelationEngine: 相関インシデントの引き上げに失敗しました",
				"incident_id", incidentID, "agent_id", a.agentID, "techniques", a.techniques)
		}
	case errors.Is(err, pgx.ErrNoRows):
		// No active case: create a fresh correlation incident and record the
		// agent-level group so subsequent runs absorb into it.
		id, e := ce.incidentStore.CreateCorrelationIncident(ctx, a.agentID, a.signals, a.count)
		if e != nil {
			// **ここは `tick.Run` で回している仕事の中です。** 部品の
			// 件数だけ数えると、この回は成功として刻まれます。
			tick.FailComponent(ctx, "correlation", e, "CorrelationEngine: インシデント自動作成に失敗しました",
				"agent_id", a.agentID, "techniques", a.techniques, "alert_count", a.count)
			return
		}
		incidentID = id
		if _, e := ce.pool.Exec(ctx, `
			INSERT INTO correlation_groups
			    (agent_id, mitre_technique, first_seen_at, last_seen_at, alert_count, incident_id)
			VALUES ($1, '*', NOW(), NOW(), $2, $3::uuid)
		`, a.agentID, a.count, incidentID); e != nil {
			slog.Warn("CorrelationEngine: correlation_groups への書き込みに失敗しました", "incident_id", incidentID, "error", e)
		}
		slog.Info("CorrelationEngine: 相関インシデントを自動作成しました",
			"agent_id", a.agentID, "techniques", a.techniques, "alert_count", a.count, "incident_id", incidentID)
		ce.supersedePreviousCases(ctx, a.agentID, incidentID)
	default:
		slog.Warn("CorrelationEngine: ケース検索に失敗しました", "agent_id", a.agentID, "error", err)
		return
	}

	// Link the constituent alerts (idempotent) so the incident drills down to its
	// evidence. Without this, an auto-created incident shows only a summary and an
	// analyst cannot pivot to the underlying alerts.
	if incidentID != "" && len(a.alertIDs) > 0 {
		var linked int
		if e := ce.pool.QueryRow(ctx,
			"SELECT COUNT(*) FROM incident_alerts WHERE incident_id = $1::uuid", incidentID,
		).Scan(&linked); e != nil {
			slog.Warn("CorrelationEngine: 紐付け済みアラート数の取得に失敗しました", "incident_id", incidentID, "error", e)
			return
		}
		batch := boundLinkBatch(a.alertIDs, linked)
		if len(batch) == 0 {
			slog.Info("CorrelationEngine: 紐付け上限に達したためアラート紐付けをスキップします",
				"incident_id", incidentID, "linked", linked, "cap", maxLinkedAlertsPerIncident,
				"window_alert_count", a.count)
			return
		}
		if e := ce.incidentStore.LinkAlerts(ctx, incidentID, batch); e != nil {
			slog.Warn("CorrelationEngine: アラート紐付けに失敗しました", "incident_id", incidentID, "error", e)
		}
	}
}

// supersedePreviousCases は、caseMaxAge を過ぎて新しいケースを立てたときに、
// **同じ端末の前のケースを後継へ引き継いで閉じます。**
//
// ★**立て直すだけでは、前のインシデントが open のまま残ります。**
//
// caseMaxAge（7 日）で立て直す設計は「1 件を人が読み通せる単位に保つ」ため
// ですが、立て直した側は前のインシデントに触っていませんでした。相関の
// インシデントは重大度 8〜10 で、`StaleIncidentCloser` は既定で重大度 8 以下・
// 90 日しか閉じないので、**活動が続く端末では 7 日ごとに 1 件ずつ、重大度 9〜10
// の open が永久に積み上がります。**
//
// 検証EC2 の実測 (2026-12-13): 4 端末で 84 件が同時に open（46・19・10・9）、
// 重大度 8 が 12・9 が 25・10 が 47。担当者・メモ・コメントの付いたものは 0 件。
//
// 閉じるのは**人が触っていないもの**だけです（status が open で担当者が無い）。
// 調査中・封じ込め済み・担当者付きの事案は、人の判断の途中なので残します。
//
// **重大度は後継へ持ち越します。** 後継は今の窓の内容で重大度が決まるので、
// 前のケースが重大度 10 でも後継が 7 で立つことがあります。そのまま前を
// 閉じると、端末の重大事案の信号が一覧から消えます（EscalateCorrelationIncident
// の注記と同じ理由。積み上がりを直して重大事案を消しては本末転倒）。
func (ce *CorrelationEngine) supersedePreviousCases(ctx context.Context, agentID, incidentID string) {
	var closed, carried int
	err := ce.pool.QueryRow(ctx, `
		WITH prev AS (
			SELECT DISTINCT i.id
			FROM correlation_groups cg
			JOIN incidents i ON i.id = cg.incident_id
			WHERE cg.agent_id        = $1
			  AND cg.mitre_technique = '*'
			  AND i.id              <> $2::uuid
			  AND i.status          IN (`+alertstatus.IncidentUntriagedSQL+`)
			  AND i.assigned_to     IS NULL
			  -- 再利用の検索と同じテナントの絞り方。ほかのテナントの事案は閉じない。
			  AND i.tenant_id = COALESCE(
			        (SELECT ag.tenant_id FROM agents ag WHERE ag.id::text = cg.agent_id),
			        `+store.TenantColumnDefaultSQL+`)
		), done AS (
			UPDATE incidents i
			   SET status      = 'closed',
			       resolved_at = COALESCE(i.resolved_at, NOW()),
			       description = COALESCE(i.description, '') || $3 || $5 || $4,
			       updated_at  = NOW()
			  FROM prev
			 WHERE i.id = prev.id
			   -- ★人が触っていないことを、更新する行の上で**もう一度**確かめる。
			   -- prev は文の開始時点の版を読むので、その間に分析者が担当を付けたり
			   -- investigating にしたりすると、prev の条件だけでは古い版で通って
			   -- しまう。UPDATE の WHERE に書いた条件は、並行更新を待った後に
			   -- 最新の版で評価し直される（READ COMMITTED の再評価）。
			   AND i.status       IN (`+alertstatus.IncidentUntriagedSQL+`)
			   AND i.assigned_to IS NULL
			RETURNING i.severity
		), carry AS (
			UPDATE incidents n
			   SET severity   = (SELECT MAX(severity) FROM done),
			       updated_at = NOW()
			 WHERE n.id = $2::uuid
			   AND n.severity < (SELECT COALESCE(MAX(severity), 0) FROM done)
			RETURNING n.severity
		)
		SELECT (SELECT COUNT(*) FROM done), (SELECT COALESCE(MAX(severity), 0) FROM carry)`,
		agentID, incidentID,
		"\n\n"+supersededIncidentMark+" 同じ端末の相関ケースが再利用期間を過ぎたため、後継の事案 ",
		" へ引き継いで閉じました。人が触っていない事案だけを閉じています。",
		// $2 は uuid として比べるので、文面に埋める分は別の引数で渡す
		// （同じ引数を uuid と text の両方に使うと 42P08 で落ちる）。
		incidentID,
	).Scan(&closed, &carried)
	if err != nil {
		// **部品の失敗として刻みます。** 黙って落とすと、積み上がりが
		// 戻ってきても「閉じる対象が無かった」と区別できません。
		tick.FailComponent(ctx, "correlation", err,
			"CorrelationEngine: 前の相関インシデントを閉じられませんでした",
			"agent_id", agentID, "incident_id", incidentID)
		return
	}
	if closed > 0 {
		slog.Info("CorrelationEngine: 前の相関インシデントを後継へ引き継いで閉じました",
			"agent_id", agentID, "incident_id", incidentID, "closed", closed, "carried_severity", carried)
	}
}

// supersededIncidentMark は後継へ引き継いで閉じた印。StaleIncidentCloser の
// `[自動クローズ]` と同じく、後から `description LIKE` で引けるようにする。
const supersededIncidentMark = "[自動クローズ:後継へ引継ぎ]"

// boundLinkBatch truncates one run's alert batch to what still fits under
// maxLinkedAlertsPerIncident, given that `linked` alerts are already attached to
// the case. Returns nil once the cap is reached. Note that some of alertIDs may
// already be linked (LinkAlerts is idempotent), so a run can under-fill the
// budget; the next run tops the case up. Pure (no I/O) so it is unit-tested.
func boundLinkBatch(alertIDs []string, linked int) []string {
	remaining := maxLinkedAlertsPerIncident - linked
	if remaining <= 0 {
		return nil
	}
	if len(alertIDs) > remaining {
		return alertIDs[:remaining]
	}
	return alertIDs
}

// sortedNonEmpty returns the input with blanks removed and a stable order, so
// incident titles list techniques deterministically.
func sortedNonEmpty(in []string) []string {
	out := in[:0:0]
	for _, s := range in {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// BuildCorrelationIncidentContent returns the title, description and severity for
// an auto-created correlation incident, given the agent display name, the
// correlated MITRE techniques with the highest severity each one fired at, and
// the total alert count. Pure (no I/O) so it is unit-tested directly.
//
// ★**重大度は技術の数では決めない**（CorrelationSeverity の注記、P4-31）。
// 構成アラートの最大の重大度を基準にし、鎖が後段まで進んでいるときだけ
// 引き上げる。根拠は説明欄に書く —— 画面の重大度が旧実装より下がるので、
// 「なぜこの値か」を読めないと取りこぼしと区別がつかない。
func BuildCorrelationIncidentContent(displayName string, signals []TechniqueSignal, alertCount int) (title, description string, severity int) {
	techniques := techniquesOf(signals)
	techList := strings.Join(techniques, ", ")
	if techList == "" {
		techList = "不明"
	}
	basis := CorrelationSeverity(signals)
	severity = basis.Severity

	var why string
	if basis.Peak > 0 {
		why = fmt.Sprintf("重大度 %d の根拠: 構成アラートの最大 %d", severity, basis.Peak)
	} else {
		why = fmt.Sprintf("重大度 %d の根拠: 構成アラートの重大度が不明のため既定値", severity)
	}
	if basis.Bonus > 0 {
		why += fmt.Sprintf("、キルチェーンの後段まで進んでいるため +%d（戦術 %d 個: %s。後段: %s）",
			basis.Bonus, len(basis.Tactics), strings.Join(basis.Tactics, ", "),
			strings.Join(basis.LateTactics, ", "))
	} else if len(basis.Tactics) > 0 {
		why += fmt.Sprintf("（戦術 %d 個: %s。後段まで進んだ鎖ではないので加点なし）",
			len(basis.Tactics), strings.Join(basis.Tactics, ", "))
	}
	why += "。"

	if len(basis.Tactics) >= 2 {
		title = fmt.Sprintf("[相関] 多段攻撃の疑い: エージェント %s で %d 戦術横断 (%s)",
			displayName, len(basis.Tactics), techList)
		description = fmt.Sprintf(
			"エージェント %s が相関ウィンドウ内に %d 個の MITRE テクニック (%s) にわたり計 %d 件のアラートをトリガーしました。"+
				"複数戦術の相関により多段攻撃の疑いとしてインシデントを自動生成しました。構成アラートを本インシデントに紐付けています。%s",
			displayName, len(techniques), techList, alertCount, why)
	} else {
		title = fmt.Sprintf("[相関] エージェント %s で %s の反復アラート (%d件)",
			displayName, techList, alertCount)
		description = fmt.Sprintf(
			"エージェント %s が相関ウィンドウ内に MITRE テクニック %s のアラートを計 %d 件トリガーしました。"+
				"相関エンジンによりインシデントを自動生成し、構成アラートを紐付けています。%s",
			displayName, techList, alertCount, why)
	}
	return title, description, severity
}
