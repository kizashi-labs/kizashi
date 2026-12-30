package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// api イメージの 2 つのサブコマンド（2026-12-22、見直し B15）。
//
//	api-server migrate            migration を当て、専用 DB ロールにパスワードを付けて終わる
//	api-server await-migrations   イメージの migration が全部当たるまで待って終わる
//
// ★なぜ要るか: compose は api の起動時に migration を当てる（RUN_MIGRATIONS=true）。
// api は 1 台だから成り立つ。k8s では api を 2 台以上で動かし、HPA で増やすので、
// **同じ起動経路だと複数の Pod が同時に store.RunMigrations を流す**
// （RunMigrations に排他は無い。同じファイルを 2 つの Pod が別々のトランザクションで
// 当て、片方が schema_migrations の主キーで落ちて os.Exit(1) する）。
//
// そこで k8s / helm では api の RUN_MIGRATIONS を false にし、migration は
// **Job が 1 回だけ** `migrate` で当てる。api の Pod は initContainer の
// `await-migrations` で、イメージに入っている migration が全部当たるまで待つ
// （Job より先に Pod が上がっても、古いスキーマのまま動き出さない）。
//
// どちらも本番の起動と**同じ関数**（store.RunMigrations・provisionServiceRoles）を
// 呼ぶ。別の実装を持つと、CI の psql のように「本番では落ちるのに通る」経路になる
// （cmd/migrate の注記、見直し B7）。

// subcommand は os.Args から実行するサブコマンドを返す。無ければ ""（サーバとして起動）。
func subcommand(args []string) string {
	if len(args) < 2 {
		return ""
	}
	switch args[1] {
	case "migrate", "await-migrations":
		return args[1]
	}
	return ""
}

// runSubcommand は name のサブコマンドを実行し、終了コードを返す。
func runSubcommand(name string) int {
	ctx := store.WithSystemAccess(context.Background())
	dir := getEnv("MIGRATIONS_DIR", "migrations")
	switch name {
	case "migrate":
		return runMigrate(ctx, dir)
	case "await-migrations":
		wait := 20 * time.Minute
		if v := os.Getenv("AWAIT_MIGRATIONS_TIMEOUT"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				slog.Error("AWAIT_MIGRATIONS_TIMEOUT を読めません（例: 20m）", "value", v)
				return 2
			}
			wait = d
		}
		return runAwaitMigrations(ctx, dir, wait)
	}
	slog.Error("知らないサブコマンドです", "name", name)
	return 2
}

// runMigrate は migration を当て、ingestion / detection の専用 DB ロールに
// パスワードを付ける（起動時の RUN_MIGRATIONS=true と provisionServiceRoles と同じ）。
//
// ロールのパスワードは INGEST_DB_PASSWORD_FILE / DETECT_DB_PASSWORD_FILE のファイルが正。
// k8s ではそこへ Secret を載せるので、Job・api・各サービスが同じ値を読む
// （ファイルが無ければ作るが、Job の作ったファイルは Pod と一緒に消えるので、
// k8s では必ず Secret を載せること）。
func runMigrate(ctx context.Context, dir string) int {
	dbURL := mustEnv("DATABASE_URL")
	db, err := connectWithRetry(ctx, dbURL, dbWait())
	if err != nil {
		slog.Error("migration 用の所有者接続に失敗しました", "error", err)
		return 1
	}
	defer db.Close()
	if err := store.RunMigrations(ctx, db.Pool(), dir); err != nil {
		slog.Error("マイグレーションに失敗しました", "error", err)
		return 1
	}
	provisionServiceRoles(ctx, dbURL, dbURL, db)
	if count, latest, err := store.MigrationState(ctx, db.Pool()); err == nil {
		slog.Info("migration を当てました", "version", Version, "commit", Commit,
			"migrations_applied", count, "migrations_latest", latest)
	}
	return 0
}

// runAwaitMigrations は dir の migration がすべて schema_migrations に載るまで待つ。
// 載らないまま wait を過ぎたら 1 を返す（initContainer が落ち、Pod は上がらない）。
func runAwaitMigrations(ctx context.Context, dir string, wait time.Duration) int {
	files, err := store.MigrationFiles(dir)
	if err != nil {
		slog.Error("migration のファイルを読めません", "dir", dir, "error", err)
		return 1
	}
	if len(files) == 0 {
		// 0 件を「全部当たった」と読まない（MIGRATIONS_DIR の指し間違い）。
		slog.Error("migration のファイルが 1 本もありません。MIGRATIONS_DIR を確かめてください", "dir", dir)
		return 1
	}
	db, err := connectWithRetry(ctx, mustEnv("DATABASE_URL"), dbWait())
	if err != nil {
		slog.Error("データベース接続に失敗しました", "error", err)
		return 1
	}
	defer db.Close()

	deadline := time.Now().Add(wait)
	step := 2 * time.Second
	for {
		missing, err := pendingMigrations(ctx, db, files)
		switch {
		case err == nil && len(missing) == 0:
			slog.Info("migration は全部当たっています", "files", len(files))
			return 0
		case time.Now().After(deadline):
			slog.Error("migration が当たるのを待ちきれませんでした。migrate の Job を確かめてください",
				"pending", len(missing), "first_pending", firstOf(missing), "error", err)
			return 1
		}
		slog.Info("migrate の Job を待っています", "pending", len(missing), "first_pending", firstOf(missing),
			"error", err, "retry_in", step)
		select {
		case <-ctx.Done():
			return 1
		case <-time.After(step):
		}
		if step < 15*time.Second {
			step *= 2
		}
	}
}

// pendingMigrations は files のうち schema_migrations に無いものを返す。
// 表が無い（まだ 1 本も当たっていない）ときはエラーを返す。
func pendingMigrations(ctx context.Context, db *store.DB, files []string) ([]string, error) {
	rows, err := db.Pool().Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return files, fmt.Errorf("schema_migrations を読めません: %w", err)
	}
	defer rows.Close()
	applied := make(map[string]bool, len(files))
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return files, err
		}
		applied[v] = true
	}
	if err := rows.Err(); err != nil {
		return files, err
	}
	var missing []string
	for _, f := range files {
		if !applied[f] {
			missing = append(missing, f)
		}
	}
	return missing, nil
}

// dbWait は DB に繋がるまで待つ時間（MIGRATE_DB_WAIT、既定 5 分）。
//
// ★新しい配備では PostgreSQL と migrate の Job が同時に作られ、Job が先に上がる。
// store.Connect はすぐ Ping するので、待たないと Job は backoffLimit を使い切って
// 失敗のまま残り、api の Pod は initContainer で待ち続ける（Codex の指摘、#2583）。
func dbWait() time.Duration {
	if v := os.Getenv("MIGRATE_DB_WAIT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
		slog.Warn("MIGRATE_DB_WAIT を読めません。既定の 5m で待ちます", "value", v)
	}
	return 5 * time.Minute
}

// connectWithRetry は wait の間、DB に繋がるまで繋ぎ直す。
func connectWithRetry(ctx context.Context, dsn string, wait time.Duration) (*store.DB, error) {
	deadline := time.Now().Add(wait)
	step := 2 * time.Second
	for {
		db, err := store.Connect(ctx, dsn)
		if err == nil {
			return db, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		slog.Info("データベースを待っています", "error", err, "retry_in", step)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(step):
		}
		if step < 15*time.Second {
			step *= 2
		}
	}
}

func firstOf(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}
