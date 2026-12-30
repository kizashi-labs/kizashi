package detection

import (
	"testing"

	"github.com/edr-platform/server/internal/notification"
)

// 通知のルーティングは、入口（notifyAlertCreated）を通った警報しか見ません。
// 両者の閾値がずれると、ルーティングの画面が受け付ける重大度と実際に届く
// 重大度が食い違います（#2293 の Codex の指摘）。
func TestNotifyThresholdMatchesRoutingFloor(t *testing.T) {
	if notifyAlertThreshold != notification.MinRoutableSeverity {
		t.Fatalf("notifyAlertThreshold=%d と notification.MinRoutableSeverity=%d が違います。片方だけ変えないでください",
			notifyAlertThreshold, notification.MinRoutableSeverity)
	}
}
