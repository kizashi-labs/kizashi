package transport

import (
	"log/slog"

	"google.golang.org/protobuf/proto"

	v1 "github.com/edr-platform/proto/agent/v1"

	"github.com/edr-platform/agent/internal/telemetryloss"
)

// ─── 1 通の大きさに上限を設ける（2026-12-11） ─────────────────────────────
//
// サーバの受信上限は 1 通 8 MiB（ingestion の grpc.MaxRecvMsgSize）。超えると
// サーバは**ストリームごと**捨てる。送信側には上限が無いので Send は成功を返し、
// その通のイベントは黙って失われ、ストリームの張り直しまで巻き込む。
//
// バッチの上限は件数（main の maxBatchEvents = 10,000）だけで、大きさを
// 見ていなかった。コマンドラインや環境変数、スクリプトの中身を載せたイベントが
// 並ぶと、件数の上限より先に 8 MiB に届きうる。
//
// ここでは送る直前に proto.Size で測り、上限を超えるバッチをイベントの列で
// 半分ずつに割る。ack（実行結果）は先頭の通だけに残す（大きな ack は
// splitLargeAcks が既に単独の通へ出している）。
//
// ★上限は 8 MiB ではなく 6 MiB。ack・gRPC の枠・proto の付帯分を見込んだ余裕。

// maxBatchBytes は 1 通の EventBatch の大きさの上限（直列化後）。
const maxBatchBytes = 6 << 20

// splitBatchBySize は b を max 以下の通に割る。割る必要が無ければ b だけを返す。
//
// 1 件だけで max を超えるイベントは割れないので、その通は送らずに捨て、
// telemetryloss に数えて WARN を出す（送るとサーバがストリームごと捨て、
// 同じ通に載った他のものまで巻き込む）。
func splitBatchBySize(b *v1.EventBatch, max int) []*v1.EventBatch {
	if b == nil || proto.Size(b) <= max {
		return []*v1.EventBatch{b}
	}
	if len(b.Events) <= 1 {
		if len(b.Events) == 1 && len(b.Acks) > 0 {
			// ack と一緒だと超えるが、イベント単独なら収まることがある
			// （5.9 MiB のイベント＋200 KiB の ack）。ack を別の通に分ければ
			// どちらも送れるので、捨てる前にそれを試す。
			if eventOnly := withEvents(b, b.Events, nil); proto.Size(eventOnly) <= max {
				return []*v1.EventBatch{withEvents(b, nil, b.Acks), eventOnly}
			}
		}
		if len(b.Events) == 1 {
			telemetryloss.Add(telemetryloss.SendFailedEvents, 1)
			slog.Warn("1 件で送信の上限を超えるイベントを捨てました（サーバの受信上限 8 MiB）",
				"bytes", proto.Size(b), "limit", max, "event_id", b.Events[0].GetId(),
				"type", b.Events[0].GetType().String())
			if len(b.Acks) == 0 {
				return nil
			}
			// ack だけは送る（捨てるとサーバ側では timeout として畳まれる）。
			return []*v1.EventBatch{withEvents(b, nil, b.Acks)}
		}
		// イベントが無いのに大きい＝ack だけで大きい。splitLargeAcks の領分なので
		// ここでは触らない。
		return []*v1.EventBatch{b}
	}
	mid := len(b.Events) / 2
	first := withEvents(b, b.Events[:mid], b.Acks)
	second := withEvents(b, b.Events[mid:], nil)
	return append(splitBatchBySize(first, max), splitBatchBySize(second, max)...)
}

// withEvents は b の見出し（agent_id・sequence_id・platform）を写し、
// イベントと ack を差し替えた新しい通を作る。
//
// transport が付けた ID（batch_ack.go の batchIDAssigned）は写さない。割った
// 通どうしが同じ ID を持つと、サーバは 2 通目以降を重なりとして捨てる。0 に
// しておけば送る直前に別々の ID が付く。
func withEvents(b *v1.EventBatch, events []*v1.Event, acks []*v1.CommandAck) *v1.EventBatch {
	seq := b.SequenceId
	if seq&batchIDAssigned != 0 {
		seq = 0
	}
	return &v1.EventBatch{
		AgentId:    b.AgentId,
		SequenceId: seq,
		Platform:   b.Platform,
		Events:     events,
		Acks:       acks,
	}
}
