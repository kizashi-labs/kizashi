// stateful_standby.go — 公開版スタブ。
//
// 本流の同名ファイルは状態付き検知器の api 側の待機系（台帳 P5-25）で、
// 公開版は状態付き検知器そのものを同梱しない。alert_pipeline.go との接点
// （statefulStandby 型と newStatefulStandby / start）だけを no-op で満たす。
package detection

import (
	"context"

	"github.com/nats-io/nats.go/jetstream"
)

// statefulStandby はこの版では空。
type statefulStandby struct{}

func newStatefulStandby(_ *AlertPipeline) *statefulStandby { return nil }

func (s *statefulStandby) start(_ context.Context, _ jetstream.JetStream, _ jetstream.Stream) {}

// reloadRules は本流ではルールの読み直しの合図を待機系の RuleEngine に伝える
// （alert_pipeline.go が呼ぶ）。公開版は待機系を持たないので何もしない。
func (s *statefulStandby) reloadRules() {}
