package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ResponseAction represents a recorded response action against an agent.
type ResponseAction struct {
	ID          string `json:"id"`
	AgentID     string `json:"agent_id"`
	ActionType  string `json:"action_type"`
	Status      string `json:"status"`
	TriggeredBy string `json:"triggered_by"`
	// TriggeredByName is the resolved user display name (full_name/email) when
	// executed_by is a user UUID. Empty for agent/system actions or unknown
	// users — the UI falls back accordingly.
	TriggeredByName string          `json:"triggered_by_name,omitempty"`
	TriggeredAt     time.Time       `json:"triggered_at"`
	CompletedAt     *time.Time      `json:"completed_at,omitempty"`
	Error           *string         `json:"error,omitempty"`
	Details         json.RawMessage `json:"details,omitempty"`
}

// ResponseActionStore handles persistence of response actions.
type ResponseActionStore struct {
	pool *pgxpool.Pool
}

// NewResponseActionStore creates a new ResponseActionStore.
func NewResponseActionStore(db *DB) *ResponseActionStore {
	return &ResponseActionStore{pool: db.Pool()}
}

// 対応アクションの状態。migration 379 の CHECK 制約と対応する。
//
// success を直接書く手段は無い（DB 側で status_text から導出される生成列）。
// 記録したい事実がどれなのかを、呼び出し側が必ず選ぶことになる。
const (
	// StatusPending は受理したがまだ送っていない状態。
	StatusPending = "pending"
	// StatusDispatched はエージェントへ送出した状態。結果はまだ分からない。
	// 送れたことと実行できたことは別なので、ここを success にしてはいけない。
	StatusDispatched = "dispatched"
	// StatusRunning はエージェントが実行中と報告した状態。
	StatusRunning = "running"
	// StatusSuccess は完了した状態。
	StatusSuccess = "success"
	// StatusFailure は失敗した状態。
	StatusFailure = "failure"
	// StatusTimeout は送ったが期限内に結果が返らなかった状態。
	// failure と分けるのは、ネットワーク断とエージェントの拒否では
	// 復旧手順が違うため。
	StatusTimeout = "timeout"
	// StatusWarning は完了したが注意すべき結果（スキャンで検出あり等）。
	StatusWarning = "warning"
	// StatusCancelled は利用者またはエージェントが中止した状態。
	StatusCancelled = "cancelled"
	// StatusSuppressed は安全弁が「実行しない」と判断した状態（migration 431）。
	// failure でも cancelled でもない: 失敗したのではなく、実行しないことが
	// 正しい動作だった。どの安全弁が止めたかは details.outcome に入る。
	StatusSuppressed = "suppressed"
)

// Record inserts a response action record and returns its id.
//
// status には「いま確実に言えること」を渡すこと。コマンドを送っただけなら
// StatusDispatched であって StatusSuccess ではない。終了状態が判明したら
// 返り値の id を使って Complete で更新する。
func (s *ResponseActionStore) Record(ctx context.Context, agentID, actionType, status, triggeredBy string, details interface{}) (string, error) {
	var detailsJSON []byte
	if details != nil {
		var err error
		detailsJSON, err = json.Marshal(details)
		if err != nil {
			// 対応内容を落として記録だけ残すと、あとから「何をしたか」が
			// 分からない対応履歴になります。
			return "", fmt.Errorf("対応内容を記録用に変換できませんでした: %w", err)
		}
	}
	if status == "" {
		status = StatusPending
	}

	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO response_actions
		  (agent_id, action_type, executed_by, status_text, details)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id
	`, agentID, actionType, triggeredBy, status, detailsJSON).Scan(&id)
	return id, err
}

// Complete updates a response action to its terminal state.
//
// エージェントからの結果通知や、期限切れを検出したワーカーから呼ぶ。
// errMsg は失敗時の理由。空文字なら記録しない。
func (s *ResponseActionStore) Complete(ctx context.Context, id, status, errMsg string) error {
	var errPtr *string
	if errMsg != "" {
		errPtr = &errMsg
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE response_actions
		   SET status_text = $2,
		       error_msg   = COALESCE($3, error_msg)
		 WHERE id = $1
	`, id, status, errPtr)
	return err
}

// RecordFailure records a response action that could NOT be dispatched, together
// with the reason.
//
// Record's status argument was previously passed the literal "success" by every
// dispatch handler, so the audit trail said success even when the command never
// left the server. It is also the only writer of response_actions, and it never
// populated error_msg — the column existed with nothing to put in it. An audit
// trail that always says success is worse than none: it gets cited as evidence
// that a containment action happened.
func (s *ResponseActionStore) RecordFailure(ctx context.Context, agentID, actionType, triggeredBy, errMsg string, details interface{}) error {
	var detailsJSON []byte
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			detailsJSON = b
		}
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO response_actions
		  (agent_id, action_type, executed_by, status_text, details, error_msg)
		VALUES ($1, $2, $3, 'failure', $4, $5)
	`, agentID, actionType, triggeredBy, detailsJSON, errMsg)
	return err
}

// ExpireStale moves response actions that never reached a terminal state to
// StatusTimeout, and returns how many rows were changed.
//
// エージェントが死ぬ・NATS が詰まる・コマンドが握り潰される、といった場合に
// 行は dispatched のまま永遠に残る。UI 上は「実行中」に見え続けるので、
// 操作者は隔離が効いていると思い込む。放置された記録は、失敗したことすら
// 分からない記録であり、対応の証拠としては最も質が悪い。
//
// olderThan は executed_at からの経過時間。ここで failure ではなく timeout を
// 付けるのは、「結果が返らなかった」と「エージェントが拒否した」を混ぜないため。
// 前者は再送で解決することがあり、後者はしない。
//
// 手動スキャン（action_type = 'scan'）だけは、olderThan が短くても
// ScanResultDeadline まで待つ。走査そのものに最長 60 分かかる。
func (s *ResponseActionStore) ExpireStale(ctx context.Context, olderThan time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE response_actions
		   SET status_text = $1,
		       error_msg   = COALESCE(error_msg,
		                              '結果が返らないまま期限切れになりました')
		 WHERE status_text IN ($2, $3, $4)
		   AND executed_at < NOW() - CASE WHEN action_type = 'scan'
		                                  THEN GREATEST($5::interval, $6::interval)
		                                  ELSE $5::interval END
	`, StatusTimeout, StatusPending, StatusDispatched, StatusRunning,
		fmt.Sprintf("%d seconds", int(olderThan.Seconds())),
		fmt.Sprintf("%d seconds", int(ScanResultDeadline.Seconds())))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ScanResultDeadline は、手動スキャンの結果を待つ期限です。
//
// 端末は 1 回の走査を 60 分で打ち切り、そこまでの結果を送る（agent の
// manualScanBudget）。指示は送り箱で最長 15 分待つことがあり（ingestion の
// DefaultCommandTTL）、送信の再試行もある。その合計に余裕を足した値にする。
// これより短いと、まだ走っているスキャンを「期限切れ」と記録する
// （2026-12-24 の ENDPOINT-01 では、61 分で届いた結果の指示の行が 15 分で
// 期限切れになっていた）。
const ScanResultDeadline = 80 * time.Minute

const (
	// scanStartSlack は、指示を出してから走査が始まるまでに見込む最長の時間。
	scanStartSlack = 30 * time.Minute
	// scanUnknownDurationWindow は、所要時間を送らない古い agent の結果で遡る範囲。
	// 古い agent は走査に上限が無い。
	scanUnknownDurationWindow = 24 * time.Hour
)

// LinkScanResult は、届いたスキャン結果の行（resultID）を、元の指示（scan）の行へ
// 結び付けます。指示の行を結果と同じ状態に閉じ、結果の details に
// scan_action_id を残します。結び付けた指示の ID を返し、無ければ "" です。
//
// 端末は指示の ID を結果に載せない（スキャンは ACK も返さない）ので、時刻で選ぶ。
// 走査の開始は「届いた時刻 − 所要時間」で、指示は必ずそれより前にある。新しい
// 指示は走行中の走査を置き換えるので、開始より前の、まだ閉じていない指示のうち
// **最も新しいもの**が元の指示になる。置き換えた側の指示は開始より後なので
// 選ばれない。
//
// 期限切れになった行も対象にする。結果が届いた以上「結果が返らないまま」は
// 事実ではないので、その文も消す。送れなかった行（failure）は対象外。
func (s *ResponseActionStore) LinkScanResult(ctx context.Context, agentID, resultID, status string, durationSec *int) (string, error) {
	elapsed, window := 0, scanUnknownDurationWindow
	if durationSec != nil && *durationSec >= 0 {
		elapsed, window = *durationSec, scanStartSlack
	}
	var scanID string
	err := s.pool.QueryRow(ctx, `
		WITH scan AS (
			UPDATE response_actions
			   SET status_text = $3, error_msg = NULL
			 WHERE id = (
			         SELECT id FROM response_actions
			          WHERE agent_id = $1::uuid
			            AND action_type = 'scan'
			            AND status_text IN ('pending', 'dispatched', 'running', 'timeout')
			            AND executed_at <= NOW() - make_interval(secs => $4)
			            AND executed_at >= NOW() - make_interval(secs => $4 + $5)
			          ORDER BY executed_at DESC
			          LIMIT 1)
			RETURNING id
		)
		UPDATE response_actions r
		   SET details = COALESCE(r.details, '{}'::jsonb)
		                 || jsonb_build_object('scan_action_id', scan.id::text)
		  FROM scan
		 WHERE r.id = $2::uuid
		RETURNING scan.id::text
	`, agentID, resultID, status, float64(elapsed), window.Seconds()).Scan(&scanID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("スキャン結果を元の指示に結び付けられませんでした: %w", err)
	}
	return scanID, nil
}

// List returns paginated response actions for an agent, newest first.
func (s *ResponseActionStore) List(ctx context.Context, agentID string, limit, offset int) ([]*ResponseAction, int, error) {
	var total int
	err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM response_actions WHERE agent_id = $1`, agentID,
	).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	// LEFT JOIN users to resolve executed_by (a user UUID) to a display name.
	// executed_by may also be a non-UUID like "agent"/"admin"; the text-cast
	// comparison simply yields no match and triggered_by_name stays empty.
	rows, err := s.pool.Query(ctx, `
		SELECT ra.id, ra.agent_id, ra.action_type,
		       ra.status_text,
		       ra.executed_by, ra.executed_at, ra.executed_at, ra.error_msg, ra.details,
		       COALESCE(NULLIF(u.full_name, ''), u.email, '')
		FROM response_actions ra
		LEFT JOIN users u ON u.id::text = ra.executed_by
		WHERE ra.agent_id = $1
		ORDER BY ra.executed_at DESC
		LIMIT $2 OFFSET $3
	`, agentID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var actions []*ResponseAction
	for rows.Next() {
		a := &ResponseAction{}
		if err := rows.Scan(
			&a.ID, &a.AgentID, &a.ActionType, &a.Status, &a.TriggeredBy,
			&a.TriggeredAt, &a.CompletedAt, &a.Error, &a.Details, &a.TriggeredByName,
		); err != nil {
			continue
		}
		actions = append(actions, a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if actions == nil {
		actions = []*ResponseAction{}
	}
	return actions, total, nil
}

// RecentContainment reports whether a containment command was actually
// dispatched to this agent within the given window.
//
// It exists so the detection engines can tell "the endpoint's firewall just
// changed because WE changed it" from "the endpoint's firewall just changed and
// we have no idea why". Only StatusDispatched counts: a suppressed or failed
// isolation never reached the endpoint, so it cannot explain anything observed
// there. See detection.SelfRemediationSuppressor.
func (s *ResponseActionStore) RecentContainment(ctx context.Context, agentID string, within time.Duration) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM response_actions
			WHERE agent_id = $1::uuid
			  AND action_type IN ('isolate', 'unisolate')
			  AND status_text = $2
			  AND executed_at > NOW() - $3::interval
		)`, agentID, StatusDispatched, within.String()).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("直近の封じ込め操作の照会に失敗しました: %w", err)
	}
	return exists, nil
}

// execer is the slice of pgxpool.Pool / pgx.Tx that ConfirmContainmentObserved needs.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// ConfirmContainmentObserved moves the agent's latest isolate/unisolate action to
// StatusSuccess when the endpoint's own report shows that it took effect, and
// reports whether it did.
//
// **送れたことと効いたことは別** (#670)。隔離・解除は送出した時点で dispatched
// になるが、完了を返す経路が端末側に無く、行は ExpireStale で timeout になるまで
// 「実行中」のままだった。解除がハートビートの自己復旧で 32 分後に効いても、
// 記録は最後まで「効いたか分からない」で終わり、運用者は実機を確かめる
// しかなかった。端末はハートビートごとに自分が隔離中かを報告しているので、
// それが操作と一致したことを完了の証拠にする。
//
// 対象は**その端末の最新の隔離系アクション**だけで、それが reportedIsolated と
// 同じ向き（隔離中 → isolate、隔離していない → unisolate）のときに限る。古い
// 行を後の別の操作の結果で書き換えないため。送出に失敗した行（failure）と
// 抑止した行（suppressed）は対象外。
//
// **期限切れ（timeout）になった行の状態は書き換えない。** command ack の経路
// （ingestion.applyCommandAcks, #721）と同じ方針で、終了状態を上書きすると
// 「いつ確定したのか」が失われる。代わりに error_msg に「何時に端末の報告で
// 反映を確認したか」を書き足す。#670 の実例（解除が 32 分後に効いた）は、
// 既定 15 分の期限を過ぎてから反映されるので、こちらに当たる。
func ConfirmContainmentObserved(ctx context.Context, db execer, agentID string, reportedIsolated bool) (bool, error) {
	want := "unisolate"
	if reportedIsolated {
		want = "isolate"
	}
	tag, err := db.Exec(ctx, `
		UPDATE response_actions
		   SET status_text = CASE WHEN status_text IN ($4, $5) THEN $3 ELSE status_text END,
		       error_msg   = CASE WHEN status_text = $6
		                          THEN COALESCE(error_msg, '') || $7 ||
		                               to_char(NOW() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') || ' UTC）'
		                          ELSE error_msg END
		 WHERE id = (
		         SELECT id FROM response_actions
		          WHERE agent_id = $1
		            AND action_type IN ('isolate', 'unisolate')
		            AND status_text <> 'suppressed'
		          ORDER BY executed_at DESC
		          LIMIT 1)
		   AND action_type = $2
		   AND (status_text IN ($4, $5)
		        OR (status_text = $6 AND strpos(COALESCE(error_msg, ''), $8) = 0))
	`, agentID, want, StatusSuccess, StatusDispatched, StatusRunning, StatusTimeout,
		"（期限切れの後、端末の報告で反映を確認: ", "端末の報告で反映を確認")
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ConfirmContainmentObserved is the method form of the package function.
func (s *ResponseActionStore) ConfirmContainmentObserved(ctx context.Context, agentID string, reportedIsolated bool) (bool, error) {
	return ConfirmContainmentObserved(ctx, s.pool, agentID, reportedIsolated)
}
