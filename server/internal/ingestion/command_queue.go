package ingestion

// 端末へのコマンドの送り箱（見直し B11）。
//
// それまでコマンドは ingestion のメモリのキューにしか無く、api → ingestion の
// 中継（JetStream）は積んだ時点で Ack していた。ingestion の再起動・
// stream.Send の失敗のどちらでも、コマンドは黙って消えた。
//
// いまの経路:
//
//	api ──publish──▶ JetStream COMMANDS ──▶ 中継（cmd/ingestion）
//	                                          │ Enqueue（DB に書く）
//	                                          │ 書けてから Ack／書けなければ Nak
//	                                          ▼
//	                                 agent_command_queue
//	                                          │ Claim（借りる。他のストリームに渡さない）
//	                                          ▼
//	                                 EventStream の 5 秒の tick ──stream.Send──▶ 端末
//	                                          │ 成功: Sent（sent_at）
//	                                          │ 失敗: Release（戻す。次の接続で送る）
//	                                          ▼
//	                                 端末の CommandAck ──▶ Acked（acked_at）
//
// ★Send が成功した行は送り直さない。端末はコマンドの ID で重複を落とさないので
// （agent の response.Executor）、送り直すと kill_process が再利用された PID を
// 撃ち得る。Send の成功から端末の受信までに消えた分（半開きのストリーム）は
// 救えない —— 救うには端末側の重複排除が要る（負債台帳 P4 の B11 の残り）。
// その分は response_actions の期限切れ（timeout）が拾い、隔離・解除は
// ハートビートの突き合わせ（isolationHeaders）がもう 1 本の経路になる。

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/tick"
)

// 送り箱で起きたこと（edr_ingestion_command_queue_total の event）。
const (
	cmdQueueQueued         = "queued"
	cmdQueueDuplicate      = "duplicate"
	cmdQueueRelayRetry     = "relay_retry"
	cmdQueueRelayDropped   = "relay_dropped"
	cmdQueueSent           = "sent"
	cmdQueueResent         = "resent"
	cmdQueueSendFailed     = "send_failed"
	cmdQueueMarkSentFailed = "mark_sent_failed"
	cmdQueueDiscarded      = "discarded"
	cmdQueueExpiredUnsent  = "expired_unsent"
	cmdQueueAcked          = "acked"
	cmdQueueClaimFailed    = "claim_failed"
	cmdQueueAckMarkFailed  = "ack_mark_failed"
	cmdQueueLeaseLost      = "lease_lost"
)

// NoteCommandQueue は送り箱の出来事を 1 つ数える（中継の側からも使う）。
func NoteCommandQueue(event string) {
	metrics.IngestionCommandQueue.WithLabelValues(event).Inc()
}

// 中継が数える出来事。cmd/ingestion から名前で引けるように出しておく。
const (
	CommandQueueRelayRetry   = cmdQueueRelayRetry
	CommandQueueRelayDropped = cmdQueueRelayDropped
)

// ErrCommandRejected は、送り箱が受け付けない形のコマンド（何度書いても
// 通らない）。中継はこれを見て Nak せずに Ack し、relay_dropped と数える
// —— Nak すると JetStream が永久に送り直し続ける。
var ErrCommandRejected = errors.New("送り箱がこのコマンドを受け付けません")

// CommandQueue は、端末へ送るコマンドを EventStream が取り出す口。
type CommandQueue interface {
	// Due は、前の呼び出しから agentID 宛てに積まれた（かもしれない）ことを
	// 返し、印を下ろす。false でも、送る側は一定の間隔で Claim する
	// （別の台が積んだ分・借りの期限が切れた分はこの印に出ない）。
	Due(agentID string) bool
	// Claim は agentID 宛ての未送のコマンドを、積まれた順に借りる。
	// 借りている間は他のストリームに渡さない。
	Claim(ctx context.Context, agentID string) ([]*Command, error)
	// Hold は送る直前に、cmd の借りがまだ自分のものかを確かめて延ばす。
	// false なら借りの期限が切れて別の者が借り直し得るので、送らない。
	Hold(ctx context.Context, agentID string, cmd *Command) (bool, error)
	// Sent は stream.Send が成功したことを記録する。以後は送らない。
	Sent(ctx context.Context, agentID string, cmd *Command) error
	// Release は送れなかったコマンドを戻す。次に借りた者が送る。
	Release(ctx context.Context, agentID string, cmds []*Command)
	// Discard は送らずに捨てる（変換できない・もう待たれていない）。
	Discard(ctx context.Context, agentID string, cmd *Command, reason string)
	// Acked は端末が結果を返したことを記録する。
	Acked(ctx context.Context, agentID, commandID string)
}

// CommandEnqueuer は中継がコマンドを積む口。
type CommandEnqueuer interface {
	Enqueue(agentID string, cmd *Command) error
}

// コマンドの寿命。これを過ぎても送れていなければ、送らずに捨てる。
//
// **期限を切るのは、遅れて届く方が害になるから。** それまでのメモリのキューは
// 期限を持たず、端末が繋がるまで（ingestion が落ちなければ）何時間でも持っていた。
const (
	// DefaultCommandTTL は応答操作（隔離・解除・検疫・復元・スキャン・ライブ
	// レスポンス）の寿命。api の response_actions の期限（RESPONSE_ACTION_TIMEOUT、
	// 既定 15 分）に合わせる —— 記録が timeout に畳まれた後に端末で実行されると、
	// ACK は already_final になり、画面では「失敗」の操作が端末では効いている。
	// 隔離・解除は、これを過ぎてもハートビートの突き合わせで揃う。
	DefaultCommandTTL = 15 * time.Minute
	// killProcessTTL はプロセス終了の寿命。PID は再利用されるので、遅れて届いた
	// kill は別のプロセスを撃つ。
	killProcessTTL = 5 * time.Minute
	// stateNoticeTTL は「新しいものがある」の知らせ（ポリシー・ルール・証明書の
	// 更新）の寿命。端末は版を見て自分で取りに行くので遅れても害が無く、
	// 繋がらなかった端末に届かない方が困る。更新トークンの寿命（7 日、
	// scheduler.renewalTokenTTL）に揃える。
	stateNoticeTTL = 7 * 24 * time.Hour
	// forensicsJobTTL はフォレンジックのジョブの寿命。ジョブの期限
	// （scheduler.DefaultForensicsJobTimeout）と同じ。送る前に pending かを
	// 確かめる（claimForensicsJob）ので、これは送り箱の掃除の目安。
	forensicsJobTTL = time.Hour
)

// commandTTL は種別ごとの寿命を返す。def は応答操作の寿命（設定で変えられる）。
func commandTTL(cmdType string, def time.Duration) time.Duration {
	if def <= 0 {
		def = DefaultCommandTTL
	}
	switch cmdType {
	case "kill_process":
		if def < killProcessTTL {
			return def
		}
		return killProcessTTL
	case "apply_policy", "rules_available", "cert_renew":
		return stateNoticeTTL
	case "forensics_job":
		return forensicsJobTTL
	default:
		return def
	}
}

const (
	// commandLease は借りてから Sent／Release するまでの上限。ストリームの
	// tick の中で送り切るので数秒で足りるが、DB が詰まったときに借りたまま
	// 期限が切れて二重に送らないよう長めにとる。借りたまま台が落ちた分は、
	// これが過ぎてから別のストリームが送る。
	commandLease = 2 * time.Minute
	// claimLimit は 1 回に借りる上限。tick ごとに続きを借りる。
	claimLimit = 100
	// sentRetention は送った行を残す期間（ACK の照合と調べもの）。
	sentRetention = 24 * time.Hour
	// commandQueueDBTimeout は送り箱への 1 回の問い合わせの上限。
	commandQueueDBTimeout = 5 * time.Second
	// CommandPollFallback は印が無くても Claim する間隔（EventStream）。
	CommandPollFallback = 30 * time.Second
)

// DBCommandQueue は agent_command_queue を使う送り箱。
type DBCommandQueue struct {
	pool *pgxpool.Pool
	ttl  time.Duration
	// lease は借りの期限（試験で縮める）。
	lease time.Duration

	mu  sync.Mutex
	due map[string]struct{}
}

// NewDBCommandQueue は送り箱を作る。ttl は応答操作の寿命（0 なら既定）。
func NewDBCommandQueue(pool *pgxpool.Pool, ttl time.Duration) *DBCommandQueue {
	if ttl <= 0 {
		ttl = DefaultCommandTTL
	}
	return &DBCommandQueue{pool: pool, ttl: ttl, lease: commandLease, due: make(map[string]struct{})}
}

// Enqueue は送り箱に書く。書けてはじめて nil を返す（中継はそれを見て Ack する）。
//
// 同じ (agent_id, id) が既にあれば何もしない —— JetStream は Ack が届かなかった
// 通を送り直すので、同じコマンドが 2 回来る。
func (q *DBCommandQueue) Enqueue(agentID string, cmd *Command) error {
	if agentID == "" || cmd == nil || cmd.ID == "" || cmd.Type == "" {
		return fmt.Errorf("%w: agent_id・ID・種別は必須です", ErrCommandRejected)
	}
	issued := cmd.IssuedAt
	if issued.IsZero() {
		issued = time.Now()
	}
	payload := []byte(cmd.Payload)
	if payload == nil {
		payload = []byte{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandQueueDBTimeout)
	defer cancel()
	// 寿命は積んだ時刻から数える（issued_at は api の時計ではなく中継の時計）。
	tag, err := q.pool.Exec(ctx, `
		INSERT INTO agent_command_queue (agent_id, id, type, payload, issued_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, clock_timestamp() + $6::interval)
		ON CONFLICT (agent_id, id) DO NOTHING`,
		agentID, cmd.ID, cmd.Type, payload, issued,
		fmt.Sprintf("%d seconds", int(commandTTL(cmd.Type, q.ttl).Seconds())))
	if err != nil {
		var pgErr *pgconn.PgError
		// 22（データの形）・23（制約）は何度書いても通らない。
		if errors.As(err, &pgErr) && len(pgErr.Code) >= 2 && (pgErr.Code[:2] == "22" || pgErr.Code[:2] == "23") {
			return fmt.Errorf("%w: %v", ErrCommandRejected, err)
		}
		return fmt.Errorf("送り箱に書けません: %w", err)
	}
	if tag.RowsAffected() == 0 {
		NoteCommandQueue(cmdQueueDuplicate)
	} else {
		NoteCommandQueue(cmdQueueQueued)
	}
	q.mu.Lock()
	q.due[agentID] = struct{}{}
	q.mu.Unlock()
	return nil
}

// Due は CommandQueue.Due。
func (q *DBCommandQueue) Due(agentID string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	_, ok := q.due[agentID]
	delete(q.due, agentID)
	return ok
}

// Claim は CommandQueue.Claim。
//
// ★**先に積まれた行を誰かが借りている間は、その後ろを借りない**（Codex の指摘）。
// 借りた台が送る前に落ちると、その行は借りの期限まで見えない。後ろの行だけを
// 先に送ると、isolate の後に積んだ unisolate が先に届き、期限の後に isolate が
// 届いて**端末が隔離されたまま**になる。同じ端末への Claim は勧告ロックで
// 1 本ずつにする（同時に 2 本走ると、互いの借りがまだ見えない）。
func (q *DBCommandQueue) Claim(ctx context.Context, agentID string) ([]*Command, error) {
	ctx, cancel := context.WithTimeout(ctx, commandQueueDBTimeout)
	defer cancel()
	tx, err := q.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("送り箱を読めません: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 2826))`, "agent_command_queue:"+agentID); err != nil {
		return nil, fmt.Errorf("送り箱を読めません: %w", err)
	}
	rows, err := tx.Query(ctx, `
		UPDATE agent_command_queue AS q
		   SET lease_until = clock_timestamp() + $2::interval,
		       lease_token = gen_random_uuid()::text,
		       attempts    = q.attempts + 1
		  FROM (SELECT c.agent_id, c.id
		          FROM agent_command_queue AS c
		         WHERE c.agent_id = $1
		           AND c.sent_at IS NULL
		           AND c.expires_at > clock_timestamp()
		           AND (c.lease_until IS NULL OR c.lease_until < clock_timestamp())
		           AND NOT EXISTS (
		                 SELECT 1 FROM agent_command_queue AS e
		                  WHERE e.agent_id = c.agent_id
		                    AND e.sent_at IS NULL
		                    AND e.expires_at > clock_timestamp()
		                    AND e.lease_until >= clock_timestamp()
		                    AND (e.queued_at, e.id) < (c.queued_at, c.id))
		         ORDER BY c.queued_at, c.id
		         LIMIT $3) AS c
		 WHERE q.agent_id = c.agent_id AND q.id = c.id
		RETURNING q.id, q.type, q.payload, q.issued_at, q.attempts, q.queued_at, q.lease_token`,
		agentID, fmt.Sprintf("%d milliseconds", q.lease.Milliseconds()), claimLimit)
	if err != nil {
		return nil, fmt.Errorf("送り箱を読めません: %w", err)
	}
	defer rows.Close()
	type claimed struct {
		cmd    *Command
		queued time.Time
	}
	var got []claimed
	for rows.Next() {
		var c Command
		var payload []byte
		var queued time.Time
		if err := rows.Scan(&c.ID, &c.Type, &payload, &c.IssuedAt, &c.Attempts, &queued, &c.leaseToken); err != nil {
			return nil, fmt.Errorf("送り箱の行を読めません: %w", err)
		}
		c.Payload = payload
		got = append(got, claimed{&c, queued})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("送り箱を読めません: %w", err)
	}
	rows.Close()
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("送り箱を借りられません: %w", err)
	}
	// RETURNING の順は保証されないので、積まれた順に並べ直す（isolate の後の
	// unisolate を先に送らない）。
	sort.SliceStable(got, func(i, j int) bool {
		if !got[i].queued.Equal(got[j].queued) {
			return got[i].queued.Before(got[j].queued)
		}
		return got[i].cmd.ID < got[j].cmd.ID
	})
	out := make([]*Command, len(got))
	for i, g := range got {
		out[i] = g.cmd
	}
	return out, nil
}

// Hold は CommandQueue.Hold。借りの印が自分のもので、借りも寿命
// （expires_at）も切れていなければ借りを延ばして true。寿命も見るのは、借りた
// 後に前の行の送信に時間がかかって寿命を過ぎた kill_process を送らないため
// （Codex の指摘）。Sent を 1 件ずつ書く間に DB が詰まって、まとめて借りた
// 後ろの行の期限が切れても、別の者が借り直した行は送らない（Codex の指摘）。
func (q *DBCommandQueue) Hold(ctx context.Context, agentID string, cmd *Command) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, commandQueueDBTimeout)
	defer cancel()
	tag, err := q.pool.Exec(ctx, `
		UPDATE agent_command_queue
		   SET lease_until = clock_timestamp() + $4::interval
		 WHERE agent_id = $1 AND id = $2 AND lease_token = $3
		   AND sent_at IS NULL AND lease_until > clock_timestamp()
		   AND expires_at > clock_timestamp()`,
		agentID, cmd.ID, cmd.leaseToken, fmt.Sprintf("%d milliseconds", q.lease.Milliseconds()))
	if err != nil {
		return false, fmt.Errorf("借りを延ばせません: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// Sent は CommandQueue.Sent。
func (q *DBCommandQueue) Sent(ctx context.Context, agentID string, cmd *Command) error {
	if cmd.Attempts > 1 {
		NoteCommandQueue(cmdQueueResent)
	}
	NoteCommandQueue(cmdQueueSent)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandQueueDBTimeout)
	defer cancel()
	_, err := q.pool.Exec(ctx, `
		UPDATE agent_command_queue
		   SET sent_at = clock_timestamp(), lease_until = NULL
		 WHERE agent_id = $1 AND id = $2`, agentID, cmd.ID)
	if err != nil {
		// 借りの期限が過ぎると、もう一度送られ得る。数えて残す。
		NoteCommandQueue(cmdQueueMarkSentFailed)
		slog.Warn("コマンドを送りましたが、送ったことを送り箱に書けませんでした（借りの期限の後に二重に送り得ます）",
			"agent", agentID, "command_id", cmd.ID, "type", cmd.Type, "error", err)
		return err
	}
	return nil
}

// Release は CommandQueue.Release。
//
// ★呼ばれるのはストリームが切れた直後なので、そのストリームの ctx は
// 取り消されていることが多い。取り消しを外して書く。書けなくても、借りの期限が
// 過ぎれば次に借りた者が送る（消えない）。
func (q *DBCommandQueue) Release(ctx context.Context, agentID string, cmds []*Command) {
	if len(cmds) == 0 {
		return
	}
	ids := make([]string, len(cmds))
	tokens := make([]string, len(cmds))
	for i, c := range cmds {
		ids[i], tokens[i] = c.ID, c.leaseToken
		NoteCommandQueue(cmdQueueSendFailed)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandQueueDBTimeout)
	defer cancel()
	if _, err := q.pool.Exec(ctx, `
		UPDATE agent_command_queue
		   SET lease_until = NULL, lease_token = NULL
		 WHERE agent_id = $1 AND sent_at IS NULL
		   AND (id, lease_token) IN (SELECT * FROM unnest($2::text[], $3::text[]))`, agentID, ids, tokens); err != nil {
		slog.Warn("送れなかったコマンドを送り箱へ戻せませんでした（借りの期限の後に送ります）",
			"agent", agentID, "count", len(ids), "error", err)
	}
	q.mu.Lock()
	q.due[agentID] = struct{}{}
	q.mu.Unlock()
}

// Discard は CommandQueue.Discard。
func (q *DBCommandQueue) Discard(ctx context.Context, agentID string, cmd *Command, reason string) {
	NoteCommandQueue(cmdQueueDiscarded)
	slog.Warn("コマンドを送らずに捨てました", "agent", agentID, "command_id", cmd.ID, "type", cmd.Type, "reason", reason)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandQueueDBTimeout)
	defer cancel()
	if _, err := q.pool.Exec(ctx, `DELETE FROM agent_command_queue WHERE agent_id = $1 AND id = $2`,
		agentID, cmd.ID); err != nil {
		slog.Warn("捨てたコマンドを送り箱から消せませんでした（期限まで借り出されます）",
			"agent", agentID, "command_id", cmd.ID, "error", err)
	}
}

// Acked は CommandQueue.Acked。送っていない行（端末が別経路で受けた）も
// 送ったことにして、以後は送らない。
func (q *DBCommandQueue) Acked(ctx context.Context, agentID, commandID string) {
	if commandID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, commandQueueDBTimeout)
	defer cancel()
	tag, err := q.pool.Exec(ctx, `
		UPDATE agent_command_queue
		   SET acked_at = clock_timestamp(),
		       sent_at  = COALESCE(sent_at, clock_timestamp()),
		       lease_until = NULL
		 WHERE agent_id = $1 AND id = $2 AND acked_at IS NULL`, agentID, commandID)
	switch {
	case err != nil:
		// 書けなくても消えはしない。送った行なら二度と送らず、未送の行なら
		// 次の接続でもう一度送られ得る（端末は 2 回実行する。kill_process の
		// 寿命を短くしてある理由の 1 つ）。
		NoteCommandQueue(cmdQueueAckMarkFailed)
		slog.Warn("端末の ACK を送り箱に書けませんでした", "agent", agentID, "command_id", commandID, "error", err)
	case tag.RowsAffected() > 0:
		NoteCommandQueue(cmdQueueAcked)
	}
}

// Prune は期限までに送れなかった行を捨てて数え、送ってから sentRetention を
// 過ぎた行を消す。捨てた行は 1 件ずつ Warn に残す（**黙って消さない**）。
func (q *DBCommandQueue) Prune(ctx context.Context) (expired int, err error) {
	ctx, cancel := context.WithTimeout(ctx, commandQueueDBTimeout)
	defer cancel()
	rows, err := q.pool.Query(ctx, `
		DELETE FROM agent_command_queue
		 WHERE sent_at IS NULL AND expires_at <= clock_timestamp()
		RETURNING agent_id, id, type, attempts, issued_at`)
	if err != nil {
		return 0, fmt.Errorf("期限切れのコマンドを消せません: %w", err)
	}
	for rows.Next() {
		var agentID, id, typ string
		var attempts int
		var issued time.Time
		if err := rows.Scan(&agentID, &id, &typ, &attempts, &issued); err != nil {
			rows.Close()
			return expired, fmt.Errorf("期限切れのコマンドを読めません: %w", err)
		}
		expired++
		NoteCommandQueue(cmdQueueExpiredUnsent)
		slog.Warn("期限までに端末へ送れなかったコマンドを捨てました",
			"agent", agentID, "command_id", id, "type", typ, "attempts", attempts, "issued_at", issued)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return expired, fmt.Errorf("期限切れのコマンドを読めません: %w", err)
	}
	if _, err := q.pool.Exec(ctx, `
		DELETE FROM agent_command_queue
		 WHERE sent_at IS NOT NULL AND sent_at < clock_timestamp() - $1::interval`,
		fmt.Sprintf("%d seconds", int(sentRetention.Seconds()))); err != nil {
		return expired, fmt.Errorf("送った行を消せません: %w", err)
	}
	return expired, nil
}

// commandQueuePruneWorker は RunPrune が tick に名乗る名前（失敗の部品名も同じ）。
const commandQueuePruneWorker = "command_queue_prune"

// RunPrune は ctx が終わるまで every ごとに Prune する。
//
// 回ったことは tick.Run で残す。期限切れのコマンドを数えて残す
// （expired_unsent）のはここだけなので、止まっていると「届かなかった
// コマンドは無い」と「誰も数えていない」が外から同じに見える。
//
// ingestion が複数台でも tick.Exclusive にはしない。DELETE … RETURNING は
// 1 行を 1 台にしか返さないので、同時に回っても二重に数えない。
func (q *DBCommandQueue) RunPrune(ctx context.Context, every time.Duration) {
	tick.Register(commandQueuePruneWorker, every)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick.Run(ctx, commandQueuePruneWorker, func(ctx context.Context) {
				if _, err := q.Prune(ctx); err != nil {
					tick.FailComponent(ctx, commandQueuePruneWorker, err,
						"コマンドの送り箱を掃除できませんでした")
				}
			})
		}
	}
}

var (
	_ CommandQueue    = (*DBCommandQueue)(nil)
	_ CommandEnqueuer = (*DBCommandQueue)(nil)
)
