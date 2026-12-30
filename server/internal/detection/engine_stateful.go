// engine_stateful.go — 公開版スタブ。
//
// 本流の同名ファイルは状態保持型（レート・相関）検知器の束を Engine にぶら下げる
// 継ぎ目で、公開版はそれらの検知器を同梱しない。engine.go 側との接点
// （statefulDetectors 型と 2 メソッド）だけを no-op で満たす。
package detection

import (
	"context"
	"time"

	detectionrules "github.com/edr-platform/server/internal/detection/rules"
)

// statefulDetectors はこの版では空。個々の検知器は同梱していない。
type statefulDetectors struct{}

func newStatefulDetectors(_ EngineConfig) statefulDetectors { return statefulDetectors{} }

// enrichCountryCode はこの版では何もしない（country_code の付与は同梱していない）。
func (e *Engine) enrichCountryCode(_ string, _ map[string]interface{}) {}

// observeStatefulDetectors はこの版では受け取った matches を返す。ただし相関にだけ
// 使う Sigma の一致（RuleMatch.CorrelationOnly）は落とす。この版には受け取る相関器が
// 無く、アラートは api が書くので、返すと同じ事象が 2 行になる（本流では
// statefulDetectors.observe が取り分けてランサムウェア相関器に渡している）。
func (e *Engine) observeStatefulDetectors(_ *EventEnvelope, _ map[string]interface{}, _ time.Time, matches []*detectionrules.RuleMatch) []*detectionrules.RuleMatch {
	out := matches[:0:0]
	for _, m := range matches {
		if m != nil && m.CorrelationOnly {
			continue
		}
		out = append(out, m)
	}
	return out
}

// coveredByStandby はこの版では常に false（api の待機系を同梱していない）。
func (e *Engine) coveredByStandby(_ context.Context, _ *detectionrules.RuleMatch, _ *StoredAlert) bool {
	return false
}

// flushFileBursts は本流ではファイルの大量変更の窓を閉じて所見を出す
// （engine.go が背景ワーカーとして起動する）。公開版はファイルバースト検知を
// 持たないので、すぐに戻る（safego.Loop は panic しない限り回し直さない）。
func (e *Engine) flushFileBursts(_ context.Context) {}
