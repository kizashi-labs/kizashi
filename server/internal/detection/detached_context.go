package detection

import (
	"context"

	"github.com/edr-platform/server/internal/store"
)

// detachedSystemContext は、**引き金になった要求より長く生きる仕事**のための
// 文脈を返す。
//
// AlertPipeline は NATS から流れてくるイベントを処理し、相関や自動対応を
// `go` で切り離して走らせる。切り離す以上、要求の ctx は使えない —— 要求が
// 終わると cancel され、書き込みが途中で落ちる。そこで `context.Background()`
// が使われていた。
//
// **しかしそれはテナントの名乗りも捨てる。** `cmd/api/main.go` は root ctx に
// `store.WithSystemAccess` を張っているが、`context.Background()` はそこから
// 生えていないので何も持っていない。RLS の「未設定なら全テナント可」という
// 抜け道は migration 451 / 453 / 454 / 455 で落としてあるため、名乗らない接続の
// 書き込みは **42501 で拒まれる**。
//
// 実測（検証環境、2026-09-03）:
//
//	WARN correlation: failed to persist incident
//	  error="new row violates row-level security policy for table \"incidents\""
//
// **インシデントが 1 件も保存されていなかった。** 相関は成立しており、ログにも
// `correlation: incident created` が出る。画面に出ないだけである。しかも
// `persistIncident` の失敗は `slog.Warn` で、呼び出し側は戻り値を見ていない
// ので、**検知としては成功したように見える**。
//
// 切り離すことと名乗らないことは別の話なので、分けて扱う。
func detachedSystemContext() context.Context {
	return store.WithSystemAccess(context.Background())
}
