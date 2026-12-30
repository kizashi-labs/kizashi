package detection

import (
	"errors"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nats-io/nats.go/jetstream"
)

// ─── alert-pipeline の consumer と ack（2026-12-18 見直し A5） ───────────
//
// ★**以前は handleEvent の後に必ず Ack していた。** handleEvent はエラーを
// 返さなかったので、DB の一時障害や停止時（SIGTERM で ctx が切れ、INSERT が
// `context canceled` で落ちる）に作れなかったアラートは、**再配信されずに
// 失われていた**。数えていたのは edr_alert_insert_failures_total だけで、
// その一致がもう一度評価される道は無かった。
//
// いまは handleEvent が結果を返し、それで ack の仕方を決める:
//
//	成功（作った・畳んだ・抑制した・一致なし）  Ack
//	一時失敗（DB に届かない・ctx が切れた）     NakWithDelay（再配信させる）
//	恒久失敗（JSON が読めない・22/23/42 系）    Term（何度送っても同じなので送らせない）
//	一時失敗が最後の配信で起きた               Term ＋ exhausted を計上
//
// どれも edr_alert_pipeline_messages_total{outcome} に出る。

// AlertPipelineConsumerName は api の AlertPipeline が使う durable consumer の名前。
const AlertPipelineConsumerName = "alert-pipeline"

const (
	// alertPipelineConcurrency は同時に処理するイベントの数（Start のセマフォ）。
	alertPipelineConcurrency = 20

	// alertPipelineMaxAckPending は **並列数の 3 倍** に揃える（server-detect の
	// engine.go と同じ形）。
	//
	// ★指定しないと JetStream の既定 1000 になる。JetStream は MaxAckPending まで
	// 先に配って AckWait の時計を進めるが、処理するのは同時に 20 件だけなので、
	// 残りは手元の待ち行列で AckWait を使い切る。server-detect では
	// 1024 件・20 並列で末尾の待ちが約 64 秒になり、30 秒の AckWait を超えて
	// **処理される前に再配信される嵐**になった（実測。engine.go の注記）。
	// こちらは既定 1000・20 並列で同じ形のまま残っていた。MaxDeliver が 3 なので、
	// 嵐になると重複（再配信）と取りこぼし（3 回で打ち切り）の両方が起きる。
	alertPipelineMaxAckPending = alertPipelineConcurrency * 3

	// alertPipelineAckWait は配った後に Ack を待つ時間。既定の 30 秒から 60 秒へ
	// 明示する（engine.go と同じ値）。並列数×3 の先配りなら末尾の待ちは
	// 1 件の処理時間の約 3 倍で、60 秒には十分な余裕がある。
	alertPipelineAckWait = 60 * time.Second

	// alertPipelineMaxDeliver は 1 件を配る上限。Nak の再配信もここに数える。
	alertPipelineMaxDeliver = 3
)

// alertPipelineConsumerConfig は alert-pipeline の durable consumer の設定。
//
// ★**既存の consumer は CreateOrUpdateConsumer がその場で書き換える。移行の手順は要らない。**
// NATS 2.10 の consumer 更新は AckWait・MaxAckPending・MaxDeliver・
// FilterSubjects を変えてよい項目として受け付ける（変えられないのは
// DeliverPolicy・AckPolicy・Durable などで、それらはここで変えていない）。
//
// 実測 (2026-12-19、手元の nats:2.10-alpine = 2.10.29): main@acd4e1a6b と同じ設定で
// alert-pipeline を作り（max_ack_pending=1000・ack_wait=30s）、この版の Start を
// そのまま起動した。consumer は作り直されずに（created が同じ）60・1m0s へ
// 書き換わり、Start は JetStream の経路で動いた（流した 1 件が Ack された）。
//
// 反映後は `nats consumer info EVENTS alert-pipeline` の `Max Ack Pending: 60`・
// `Ack Wait: 1m0s` を見ること。万一更新が断られた場合は起動ログに
// 「durable consumer create failed — falling back to core NATS」が出て
// core NATS へ落ちる（edr_alert_pipeline_messages_total{outcome=~"core_.*"} が
// 増える）。そのときは `nats consumer rm EVENTS alert-pipeline` で消して
// api を再起動すれば作り直される（DeliverNew なので、消してから作り直すまでの
// イベントは api の経路では評価されない）。
func alertPipelineConsumerConfig() jetstream.ConsumerConfig {
	return jetstream.ConsumerConfig{
		Durable:        AlertPipelineConsumerName,
		FilterSubjects: pipelineSubjects,
		AckPolicy:      jetstream.AckExplicitPolicy,
		MaxDeliver:     alertPipelineMaxDeliver,
		MaxAckPending:  alertPipelineMaxAckPending,
		AckWait:        alertPipelineAckWait,
		// New consumer: start at the head of the stream, NOT DeliverAll — the
		// stream retains 7 days of events and replaying them would emit a flood
		// of stale alerts on first deploy.
		DeliverPolicy: jetstream.DeliverNewPolicy,
	}
}

// eventOutcome は 1 件のイベントを処理した結果。値が大きいほど重い。
type eventOutcome int

const (
	// outcomeOK は最後まで処理できた（アラートを作った・畳んだ・抑制した・一致なし）。
	outcomeOK eventOutcome = iota
	// outcomeDrop は恒久失敗。送り直しても同じ結果になる（形式不正など）。
	outcomeDrop
	// outcomeRetry は一時失敗。送り直せば作れる見込みがある（DB 障害・停止）。
	outcomeRetry
)

// worse は 2 つの結果のうち重い方を返す。1 件のイベントから複数のアラートを
// 作るので、1 つでも一時失敗なら再配信させる。
func (o eventOutcome) worse(other eventOutcome) eventOutcome {
	if other > o {
		return other
	}
	return o
}

// insertOutcome はアラートの書き込みの結果を eventOutcome に直す。
// nil（作った）と errAlertSuppressed（抑制した）は成功。
func insertOutcome(err error) eventOutcome {
	switch {
	case err == nil, errors.Is(err, errAlertSuppressed):
		return outcomeOK
	case isPermanentInsertErr(err):
		return outcomeDrop
	default:
		return outcomeRetry
	}
}

// isPermanentInsertErr は、同じ行を書き直しても必ず同じ理由で落ちる誤りかを返す。
//
// SQLSTATE の分類で見る:
//
//	22 data exception           例: 22P02（uuid でない値を uuid 列へ）
//	23 integrity constraint     例: 外部キー・一意・CHECK
//	42 syntax / access rule     例: 列や表が無い（配備のずれ。直るのは次の配備）
//
// これ以外（接続の失敗・ctx の打ち切り・08/40/53/57 系など、PgError でない誤りを
// 含む）は一時失敗として再配信させる。**迷ったら一時失敗に倒す** —— 外れても
// MaxDeliver で 3 回までしか送られない。逆に倒すと、取り戻せたアラートを捨てる。
func isPermanentInsertErr(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || len(pgErr.Code) < 2 {
		return false
	}
	switch pgErr.Code[:2] {
	case "22", "23", "42":
		return true
	}
	return false
}

// jsSettler は jetstream.Msg のうち、ack の仕方を決めるのに使う部分。
// 試験で差し替えられるように分けてある。
type jsSettler interface {
	Ack() error
	NakWithDelay(delay time.Duration) error
	Term() error
	Metadata() (*jetstream.MsgMetadata, error)
}

// alertPipelineNakDelay は一時失敗の後、何秒おいて送り直させるか。
// numDelivered はこの配信が何回目か（1 から）。
//
//	1 回目に失敗 → 15 秒後に 2 回目
//	2 回目に失敗 → 60 秒後に 3 回目（最後）
//
// DB の再起動や接続の張り直しを跨げるように、だんだん空ける。
func alertPipelineNakDelay(numDelivered uint64) time.Duration {
	if numDelivered <= 1 {
		return 15 * time.Second
	}
	return 60 * time.Second
}

// settleJetStreamMsg は処理の結果に応じて Ack / Nak / Term を返す。返した結果
// （計器のラベル）を返り値にもする。
func settleJetStreamMsg(msg jsSettler, outcome eventOutcome) string {
	var label string
	var err error
	switch outcome {
	case outcomeOK:
		label = "ack"
		// Ack が通らないと AckWait の後に再配信される。処理は済んでいるので、
		// 同じ一致は isDuplicate が畳む。
		err = msg.Ack()
	case outcomeDrop:
		label = "term"
		err = msg.Term()
	default:
		var delivered uint64 = 1
		if md, mdErr := msg.Metadata(); mdErr == nil && md != nil {
			delivered = md.NumDelivered
		}
		if delivered >= alertPipelineMaxDeliver {
			// 最後の配信。Nak しても送り直されないので、打ち切ったことを数える。
			label = "exhausted"
			slog.Error("alert_pipeline: アラートを作れないまま再配信の上限に達しました。このイベントの一致は失われます",
				"delivered", delivered, "max_deliver", alertPipelineMaxDeliver)
			err = msg.Term()
		} else {
			label = "nak"
			err = msg.NakWithDelay(alertPipelineNakDelay(delivered))
		}
	}
	if err != nil {
		// Ack が届かなければ AckWait 後に再配信、Nak / Term が届かなければ
		// AckWait 後に再配信される。どちらも失われはしないが、数えて見えるようにする。
		// 返そうとした結果（label）ではなく settle_failed として数える。
		slog.Warn("alert_pipeline: JetStream へ処理結果を返せませんでした（AckWait の後に再配信されます）",
			"outcome", label, "error", err)
		metrics.AlertPipelineMessages.WithLabelValues("settle_failed").Inc()
		return "settle_failed"
	}
	metrics.AlertPipelineMessages.WithLabelValues(label).Inc()
	return label
}

// recordCoreNATSOutcome は core NATS の経路（JetStream を使えないときの退避）での
// 結果を数える。
//
// ★**core NATS には再配信が無い。** 一時失敗も恒久失敗もその場で失われる。
// Ack/Nak の代わりに「失われた」ことを数えて見えるようにする（core_lost）。
// 畳みの鍵は JetStream の経路と同じく書き込みの失敗で戻してあるので、
// 次に同じ一致が来れば作り直せる。
func recordCoreNATSOutcome(outcome eventOutcome) string {
	label := "core_ok"
	switch outcome {
	case outcomeDrop:
		label = "core_dropped"
	case outcomeRetry:
		label = "core_lost"
		slog.Warn("alert_pipeline: core NATS の経路ではアラートを作れなかったイベントを送り直せません。この一致は失われます")
	}
	metrics.AlertPipelineMessages.WithLabelValues(label).Inc()
	return label
}
