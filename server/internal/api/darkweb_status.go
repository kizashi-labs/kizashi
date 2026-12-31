package api

import (
	"os"
	"strings"

	"github.com/edr-platform/server/internal/scheduler"
)

// darkwebRuntime は、この api でダークウェブ監視が動いているかを返します。
//
// 監視を動かすのは api 自身（cmd/api の DarkWebScheduler）なので、起動時と
// 同じ環境変数を同じ関数で判定します。以前は `enabled: true` を決め打ちで
// 返していて、既定（無効）のままでも画面に「Torプロキシ 稼働中」と出ていました。
//
// torConfigured は、.onion の死活確認をするかどうかです（TOR_PROXY_URL が空なら
// しない）。**プロキシに繋がるかは確かめていません。** 監視が無効なら、設定が
// 残っていても死活確認は動かないので false です。
func darkwebRuntime() (enabled, torConfigured bool) {
	enabled = scheduler.DarkWebEnabled(os.Getenv("DARKWEB_MONITOR_ENABLED"))
	torConfigured = enabled && strings.TrimSpace(os.Getenv("TOR_PROXY_URL")) != ""
	return enabled, torConfigured
}
