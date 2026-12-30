package scheduler

// ComplianceAlerter turns the collected compliance-posture data (endpoint
// encryption + hardening assessments) into actionable alerts. It closes the
// loop opened by the dormant-feature work: agents now report disk-encryption
// state and hardening results, so an endpoint that is unencrypted or fails its
// hardening baseline should surface as an open alert rather than only nudging a
// scorecard number.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/store"
)

const (
	// complianceCheckInterval is how often posture is re-evaluated. Compliance
	// state changes slowly, so this is far coarser than health monitoring.
	complianceCheckInterval = 30 * time.Minute
	// complianceDedupWindow suppresses repeat alerts for the same endpoint; a
	// persistent misconfiguration should not spam a new alert every cycle.
	complianceDedupWindow = 24 * time.Hour
	// hardeningScoreThreshold is the pass-rate below which a hardening baseline
	// is considered failing.
	hardeningScoreThreshold = 60.0
	// complianceSeverity is a medium-severity signal (alerts.severity is 1–10).
	complianceSeverity = 4
)

// ComplianceAlerter scans encryption/hardening posture and raises alerts.
type ComplianceAlerter struct {
	pool *pgxpool.Pool
	nc   *nats.Conn
}

// NewComplianceAlerter creates a ComplianceAlerter.
func NewComplianceAlerter(pool *pgxpool.Pool, nc *nats.Conn) *ComplianceAlerter {
	return &ComplianceAlerter{pool: pool, nc: nc}
}

// Run starts the periodic compliance-posture check. Designed to run as a goroutine.
func (a *ComplianceAlerter) Run(ctx context.Context) {
	ticker := time.NewTicker(complianceCheckInterval)
	defer ticker.Stop()
	slog.Info("コンプライアンスアラーター起動")
	// Evaluate once shortly after startup, then on every tick.
	trackRun(ctx, "compliance_alerter", a.check)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "compliance_alerter", a.check)
		}
	}
}

// complianceIssue holds a detected posture problem for one endpoint.
type complianceIssue struct {
	agentID     string
	hostname    string
	kind        string // "encryption" | "hardening"
	description string
}

func (a *ComplianceAlerter) check(ctx context.Context) {
	var issues []complianceIssue
	issues = append(issues, a.checkEncryption(ctx)...)
	issues = append(issues, a.checkHardening(ctx)...)
	for _, issue := range issues {
		a.maybeCreateAlert(ctx, issue)
	}
	a.resolveFixedPosture(ctx)
}

// resolveFixedPosture は、**是正されたことを直接確かめられた**端末の
// コンプライアンス警告を閉じる。
//
// **「issues に出てこなくなったから直った」とは読まない。** `checkEncryption`
// が書いているとおり、行が無いのは「不明」であって「暗号化済み」ではない。
// 報告が止まった端末まで `auto_resolved` にすると、**直っていないものが
// 画面から消える** —— 通知を増やす側の誤りより重い。
//
// なので判定は是正の側に置く。`agent_health_alerter` の
// `resolveRecoveredMetricsAlerts` と同じ形で、**題名の末尾だけ・開いている
// ものだけ・`auto_resolved`（人が閉じたものと区別する）**に絞る。
func (a *ComplianceAlerter) resolveFixedPosture(ctx context.Context) {
	// 暗号化: 端末が「暗号化済み」と報告している。
	a.resolveWhere(ctx, encryptionTitleSuffix, `
		EXISTS (SELECT 1 FROM endpoint_encryption e
		         WHERE e.agent_id = a.agent_id AND e.encrypted IS TRUE)`)

	// ハードニング: 最新の評定が閾値以上。**最新の 1 件だけを見る** ——
	// 過去に一度でも合格していれば閉じる、にすると、悪化した端末が閉じる。
	a.resolveWhere(ctx, hardeningTitleSuffix, `
		(SELECT ha.score FROM hardening_assessments ha
		  WHERE ha.agent_id = a.agent_id AND ha.status = 'completed'
		  ORDER BY ha.assessed_at DESC NULLS LAST, ha.created_at DESC
		  LIMIT 1) >= `+hardeningScoreThresholdSQL)
}

// resolveWhere は、題名が suffix で終わる開いた警告のうち、`fixedCond` を
// 満たすものを閉じる。
//
// ★`fixedCond` は**このファイル内の定数だけ**を渡すこと。外から来た値を
// 混ぜると gosec G202（文字列連結によるクエリ組み立て）そのものになる。
func (a *ComplianceAlerter) resolveWhere(ctx context.Context, suffix, fixedCond string) {
	// **行を読まずに件数だけ取る。** `RETURNING` を回して 1 行ずつ Scan すると、
	// Scan の失敗を `continue` で片付ける箇所が増える（`answered_with_a_value_test`
	// のラチェット）。閉じた件数は `RowsAffected` で足りる。
	tag, err := a.pool.Exec(ctx,
		`UPDATE alerts a SET status = 'auto_resolved', resolved_at = NOW()
		  WHERE a.source = 'compliance_posture'
		    AND a.status IN (`+alertstatus.ActiveSQL+`)
		    AND a.title LIKE '%' || $1
		    AND `+fixedCond, suffix)
	if err != nil {
		fail(ctx, err, "是正済みのコンプライアンス警告を閉じられません。開いたまま残ります", "suffix", suffix)
		return
	}
	if n := tag.RowsAffected(); n > 0 {
		slog.Info("是正を確認したのでコンプライアンス警告を閉じました", "count", n, "suffix", suffix)
	}
}

// checkEncryption finds endpoints that reported disk encryption as disabled.
// Endpoints that never reported (no row) are excluded — absence is "unknown",
// not "unencrypted".
func (a *ComplianceAlerter) checkEncryption(ctx context.Context) []complianceIssue {
	rows, err := a.pool.Query(ctx, `
		SELECT ag.id::text, ag.hostname, COALESCE(e.method,'')
		FROM endpoint_encryption e
		JOIN agents ag ON ag.id = e.agent_id
		WHERE e.encrypted IS FALSE
		  -- 退役した端末には出さない。dead_agent_cleanup が 30 日見えない端末を
		  -- inactive にするので、ここに残っているのは「もう無い端末の、最後に
		  -- 見えた時点の設定」。直しようがないものを毎日 警告し続けても、
		  -- **今日直せるものが埋もれるだけ**。
		  AND ag.status NOT IN (`+agentstatus.GoneSQL+`)
		LIMIT 200`)
	if err != nil {
		fail(ctx, err, "暗号化コンプライアンスチェックをスキップ")
		return nil
	}
	defer rows.Close()

	var issues []complianceIssue
	for rows.Next() {
		var id, hostname, method string
		if scanErr := rows.Scan(&id, &hostname, &method); scanErr != nil {
			continue
		}
		desc := "エンドポイントのディスク暗号化が無効です。データ保護のため暗号化を有効化してください。"
		if method != "" {
			desc = fmt.Sprintf("エンドポイントのディスク暗号化（%s）が無効です。データ保護のため暗号化を有効化してください。", method)
		}
		issues = append(issues, complianceIssue{
			agentID: id, hostname: hostname, kind: "encryption", description: desc,
		})
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "暗号化コンプライアンスの走査が途中で終わりました。見つかったぶんだけ通知します")
	}
	return issues
}

// checkHardening finds endpoints whose most-recent hardening assessment scores
// below the pass-rate threshold.
func (a *ComplianceAlerter) checkHardening(ctx context.Context) []complianceIssue {
	rows, err := a.pool.Query(ctx, `
		SELECT DISTINCT ON (ha.agent_id)
		       ag.id::text, ag.hostname, ha.score, ha.passed_checks, ha.failed_checks
		FROM hardening_assessments ha
		JOIN agents ag ON ag.id = ha.agent_id
		WHERE ha.status = 'completed'
		  -- 退役した端末は対象外（checkEncryption と同じ理由）。
		  AND ag.status NOT IN (`+agentstatus.GoneSQL+`)
		ORDER BY ha.agent_id, ha.assessed_at DESC NULLS LAST, ha.created_at DESC`)
	if err != nil {
		fail(ctx, err, "ハードニングコンプライアンスチェックをスキップ")
		return nil
	}
	defer rows.Close()

	var issues []complianceIssue
	for rows.Next() {
		var id, hostname string
		var score float64
		var passed, failed int
		if scanErr := rows.Scan(&id, &hostname, &score, &passed, &failed); scanErr != nil {
			continue
		}
		if score >= hardeningScoreThreshold {
			continue
		}
		desc := fmt.Sprintf(
			"エンドポイントのハードニング合格率が %.0f%%（%d/%d 合格）で閾値 %.0f%% を下回っています。設定を是正してください。",
			score, passed, passed+failed, hardeningScoreThreshold,
		)
		issues = append(issues, complianceIssue{
			agentID: id, hostname: hostname, kind: "hardening", description: desc,
		})
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "ハードニングコンプライアンスの走査が途中で終わりました。見つかったぶんだけ通知します")
	}
	return issues
}

// maybeCreateAlert creates an alert unless a same-kind compliance alert for this
// endpoint already exists within complianceDedupWindow.
func (a *ComplianceAlerter) maybeCreateAlert(ctx context.Context, issue complianceIssue) {
	title := a.titleFor(issue)

	// **まだ開いている同じ題の警告があれば、新しい行は作らない。**
	// 24 時間の間引きは「通知をどれだけ出すか」で、「もう立っているか」は
	// status。時間窓だけで測ると、直らない設定が続いた日数ぶん open が
	// 積み上がる（実測 2026-11-19、検証 EC2: open 647 件）。
	if a.refreshActiveAlert(ctx, issue.agentID, title) {
		return
	}

	var existing int
	// 読めなかったときに 0 件（重複なし）と読むと、同じ通知をもう一度出す（P4-23）。
	// 記録して今回は見送る。周期実行なので次の回で確かめ直す。
	if err := a.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM alerts
		 WHERE agent_id = $1::uuid
		   AND title = $2
		   AND created_at > NOW() - $3::INTERVAL`,
		issue.agentID, title,
		fmt.Sprintf("%.0f seconds", complianceDedupWindow.Seconds()),
	).Scan(&existing); err != nil {
		fail(ctx, err, "コンプライアンスアラートの重複確認を読めません。今回は出さず、次の周期で確かめ直します", "agent_id", issue.agentID, "title", title)
		return
	}
	if existing > 0 {
		return
	}

	var alertID string
	err := a.pool.QueryRow(ctx,
		`INSERT INTO alerts (rule_key, agent_id, title, description, severity, status, source, tenant_id)
		 VALUES ('detector:compliance_posture', $1::uuid, $2, $3, $4, 'open', 'compliance_posture', `+store.AlertTenantFromAgentSQL("$1::uuid")+`)
		 RETURNING id::text`,
		issue.agentID, title, issue.description, complianceSeverity,
	).Scan(&alertID)
	if err != nil {
		fail(ctx, err, "コンプライアンスアラートの作成に失敗しました", "agent_id", issue.agentID)
		return
	}

	slog.Info("コンプライアンスアラートを作成しました",
		"alert_id", alertID, "agent_id", issue.agentID, "hostname", issue.hostname, "kind", issue.kind)

	if a.nc != nil {
		payload, _ := json.Marshal(map[string]string{
			"alert_id": alertID, "agent_id": issue.agentID,
			"hostname": issue.hostname, "kind": issue.kind, "description": issue.description,
		})
		if pubErr := a.nc.Publish("alerts.new", payload); pubErr != nil {
			fail(ctx, pubErr, "alerts.new NATSパブリッシュに失敗しました")
		}
	}
}

// 題名の末尾。**`titleFor` と `resolveFixedPosture` が同じ語を使う。**
// 写しを 2 つ持つと、片方を直したときに解消だけが効かなくなる
// （`TestComplianceTitlesEndWithTheResolvedSuffixes` が留める）。
const (
	encryptionTitleSuffix = "暗号化コンプライアンス警告"
	hardeningTitleSuffix  = "ハードニングコンプライアンス警告"

	// hardeningScoreThresholdSQL は `hardeningScoreThreshold` の SQL 形。
	// **定数にしてある**（`fmt.Sprintf` で埋めると gosec G202 に当たる）。
	// 食い違いは `TestHardeningThresholdSQLMatchesGo` が留める。
	hardeningScoreThresholdSQL = "60.0"
)

func (a *ComplianceAlerter) titleFor(issue complianceIssue) string {
	if issue.kind == "encryption" {
		return fmt.Sprintf("エンドポイント %s %s", issue.hostname, encryptionTitleSuffix)
	}
	return fmt.Sprintf("エンドポイント %s %s", issue.hostname, hardeningTitleSuffix)
}

// refreshActiveAlert は、この端末・この題でまだ開いている警告があれば
// `updated_at` を進めて true を返す。
//
// **読めなかったときは true を返す**（＝作らない）。false にすると、確認
// できなかっただけで新しい行が立ち、**読めない状態が続くほど行が増える**。
func (a *ComplianceAlerter) refreshActiveAlert(ctx context.Context, agentID, title string) bool {
	var id string
	err := a.pool.QueryRow(ctx,
		`UPDATE alerts SET updated_at = NOW()
		  WHERE id = (
		        SELECT id FROM alerts
		         WHERE agent_id = $1::uuid
		           AND title = $2
		           AND status IN (`+alertstatus.ActiveSQL+`)
		         ORDER BY created_at DESC
		         LIMIT 1)
		RETURNING id::text`, agentID, title).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	if err != nil {
		fail(ctx, err, "開いているコンプライアンス警告を確認できません。今回は作らず、次の周期で確かめ直します",
			"agent_id", agentID, "title", title)
		return true
	}
	slog.Debug("開いているコンプライアンス警告を更新しました（新しい行は作りません）", "alert_id", id, "title", title)
	return true
}
