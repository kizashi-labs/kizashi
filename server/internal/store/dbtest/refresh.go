package dbtest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// refreshDeadline は、重なった更新が終わるのを待つ上限。前の更新が途中で
// 落ちて範囲だけ残った場合に、試験を黙って止めないためにある。
const refreshDeadline = 60 * time.Second

// RefreshCAGG は連続集計を更新し、**[from, to) の分が読める状態になってから**
// 返します。from / to に nil を渡すと、その側は端まで更新します。
//
// 試験から `CALL refresh_continuous_aggregate` を直に打つと、migration が登録した
// 定期ジョブと重なったときに 2 通りで外れます（2026-12-29、TimescaleDB 2.25.2 で
// ジョブと並べて 50 秒回した実測。更新 1,179 回に対して）:
//
//	エラーになる        24 回   materialization range … overlaps with existing range
//	成功と返るが未反映  179 回   ジョブが先に範囲を取っていて、まだ書き終えていない
//
// 後者は「集計に入っていない」という別の失敗に見えるので、エラーのときだけ
// やり直しても足りません。更新が通った後、処理中の範囲が無くなるまで待ちます。
func RefreshCAGG(ctx context.Context, pool *pgxpool.Pool, name string, from, to any) error {
	ctx, cancel := context.WithTimeout(ctx, refreshDeadline)
	defer cancel()
	for {
		_, err := pool.Exec(ctx,
			`CALL refresh_continuous_aggregate($1::regclass, $2::timestamptz, $3::timestamptz)`, name, from, to)
		if err == nil {
			return waitMaterialized(ctx, pool, name)
		}
		if !isRefreshOverlap(err) {
			return fmt.Errorf("dbtest: %s の更新: %w", name, err)
		}
		if waitErr := pause(ctx); waitErr != nil {
			return fmt.Errorf("dbtest: %s の更新が他の更新と重なり続けました: %w", name, err)
		}
	}
}

// waitMaterialized は、処理中の範囲が無くなるまで待ちます。
func waitMaterialized(ctx context.Context, pool *pgxpool.Pool, name string) error {
	for {
		var pending int
		if err := pool.QueryRow(ctx, `
			SELECT count(*)
			  FROM _timescaledb_catalog.continuous_aggs_materialization_ranges r
			  JOIN _timescaledb_catalog.continuous_agg c ON c.mat_hypertable_id = r.materialization_id
			 WHERE format('%I.%I', c.user_view_schema, c.user_view_name)::regclass = $1::regclass`,
			name).Scan(&pending); err != nil {
			return fmt.Errorf("dbtest: %s の処理中の範囲を読めません: %w", name, err)
		}
		if pending == 0 {
			return nil
		}
		if err := pause(ctx); err != nil {
			return fmt.Errorf("dbtest: %s の処理中の範囲が %d 件残っています: %w", name, pending, err)
		}
	}
}

// isRefreshOverlap は、別の更新が同じ範囲を処理しているというエラーか。
// 形は TimescaleDB の版で違う。どちらの番号もほかの誤りに使われるので、文言まで見る。
//
//	2.25.2      22023  materialization range … overlaps with existing range …
//	それより後  55P03  could not refresh continuous aggregate … due to a concurrent refresh
func isRefreshOverlap(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	switch pgErr.Code {
	case "22023":
		return strings.Contains(pgErr.Message, "overlaps with existing range")
	case "55P03":
		return strings.Contains(pgErr.Message, "due to a concurrent refresh")
	}
	return false
}

func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(50 * time.Millisecond):
		return nil
	}
}
