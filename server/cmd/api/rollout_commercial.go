package main

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
)

// ─── 公開版向けの差し替え（scripts/public-snapshot/overlay） ──────────────
//
// 本流の同名ファイルは段階配布（カナリア → 全台）を結線する。公開版は端末の
// 自動更新（update-check）を持たず、段階配布の実体（internal/autoupdate）も
// 同梱しないので、ここでは何もしない。
//
// **関数の名前と引数は本流と一致させること。** cmd/api/main.go は版によらず
// 同一なので、ここが食い違うと公開版だけがコンパイルできなくなる。

func logCanaryHosts(_ context.Context, _ *pgxpool.Pool, _ []string) {}

func startRolloutPromoter(_ context.Context, _ *pgxpool.Pool, _ *nats.Conn) {}

func startCanaryCoverageObserver(_ context.Context, _ *pgxpool.Pool, _ *nats.Conn, _ []string) {}
