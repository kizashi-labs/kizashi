package scheduler

// 通知の送り先の型。cspm_notify.go から切り出した。heartbeat_monitor・
// alert_notify・脆弱性スキャンなど、公開版（Kizashi）にもあるスケジューラが
// 使うので、CSPM（公開版に無い）の側に置くと公開版の server がビルドできない
// （2026-12-18 に止まっていた）。

import (
	"context"

	"github.com/edr-platform/server/internal/notification"
)

// Notifier は通知の送り先。*notification.Dispatcher が満たす。
// インターフェースで受けるのは、通知の判断と文面をスケジューラ側で
// テストできるようにするため (実際の送信は別の層の関心事)。
type Notifier interface {
	// Notify は送信を試み、実際に何件届いたかを返す。
	// **戻り値を捨ててはいけない** ---下の 2 つは設定の話しかしていないので、
	// 送信時に落ちたチャンネルはここでしか分からない。
	Notify(ctx context.Context, n *notification.AlertNotification) notification.NotifyResult
	// EnabledChannels は送信先の数。0 なら Notify は静かに何もしないので、
	// 呼ぶ前に確認して警告を出す。
	EnabledChannels() int
	// FailedChannels は有効なのに送信実装を作れなかったチャンネルの数。
	// 他に生きた送信先があると EnabledChannels は 0 にならないため、
	// これを見ないと「一部だけ届いていない」に気づけない。
	FailedChannels() int
}
