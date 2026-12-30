package detection

import (
	"context"
	"hash/fnv"
	"strings"

	"github.com/edr-platform/server/internal/safego"
)

// agentLanes runs jobs on a fixed set of workers, routing every job for the same
// agent to the same worker so that one agent's events are processed one at a time,
// in the order they were delivered.
//
// ## なぜ要るか（2026-10-14）
//
// Engine.Start は以前、届いたメッセージごとに goroutine を起こしていた（上限
// DETECTION_CONCURRENCY）。**同じ端末のイベントでも処理順が保証されない。**
// 状態を持つ検知はどれも「同じ端末のイベントが順番に来る」ことを前提にしている:
//
//   - FileBurstScorer: 「作った直後のファイルへの書き込みは数えない」(#1518) は、
//     CREATE が MODIFY より先に処理されないと効かない。検証 EC2 で、データ上は
//     MODIFY 1,066 件中 1,059 件に先行 CREATE があったのに、反映後も鳴った。
//   - SequenceEngine の順序付きルール（「認証失敗 5 回 → 権限昇格」等）は、
//     段階の処理順が入れ替わると成立しない。
//
// レーンは端末 ID のハッシュで決まるので、端末をまたいだ並列度は従来どおり。
type agentLanes struct {
	lanes []chan func()
	done  <-chan struct{} // set by run; nil until then (submit then just blocks)
}

// newAgentLanes makes n lanes, each with a queue of buf jobs. A full lane blocks
// submit — that is backpressure on the NATS delivery, not a dropped event.
func newAgentLanes(n, buf int) *agentLanes {
	if n < 1 {
		n = 1
	}
	l := &agentLanes{lanes: make([]chan func(), n)}
	for i := range l.lanes {
		l.lanes[i] = make(chan func(), buf)
	}
	return l
}

// run starts one worker per lane. Workers stop when ctx is done.
func (l *agentLanes) run(ctx context.Context) {
	l.done = ctx.Done()
	for _, ch := range l.lanes {
		safego.Loop("detection.agentLanes.lane", func() {
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-ch:
					job()
				}
			}
		})
	}
}

// submit queues job on the lane owned by the agent in subject. After shutdown the
// job is dropped unacked — JetStream redelivers it to the next consumer.
func (l *agentLanes) submit(subject string, job func()) {
	select {
	case l.lanes[l.laneFor(subject)] <- job:
	case <-l.done:
	}
}

func (l *agentLanes) laneFor(subject string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(agentKeyFromSubject(subject)))
	return int(h.Sum32() % uint32(len(l.lanes)))
}

// agentKeyFromSubject returns the agent ID from an ingestion subject
// "events.<agentID>.<type>" (internal/ingestion/handler.go). A subject of any
// other shape is used whole: it still lands on one deterministic lane.
func agentKeyFromSubject(subject string) string {
	parts := strings.SplitN(subject, ".", 3)
	if len(parts) == 3 && parts[0] == "events" && parts[1] != "" {
		return parts[1]
	}
	return subject
}
