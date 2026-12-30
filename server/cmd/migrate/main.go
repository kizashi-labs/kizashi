// Command migrate は、本番の起動（cmd/api の RUN_MIGRATIONS=true）と**同じ経路**
// —— store.RunMigrations —— で migration を流す。CI の DB 準備のためにある。
//
// 以前の CI は `psql -f … 2>/dev/null || true` で流していた（見直し B7）。
// 本番との違いは 2 つあり、どちらも「本番の起動で落ちる migration が CI では緑」
// になる向きだった:
//
//   - 失敗を捨てる。psql は ON_ERROR_STOP が無いと失敗した文を飛ばして次へ進み、
//     `|| true` が終了コードも捨てる。本番は 1 本でも失敗すると巻き戻して
//     os.Exit(1) する（api が起動しない）
//   - 文ごとに確定する。psql は文ごとに autocommit し、本番は 1 ファイルを
//     1 トランザクションで流す。`CREATE INDEX CONCURRENTLY` のようにトランザクション
//     の中で使えない文は psql では通り、本番では落ちる
//
// 失敗したら、どのファイルの何行目あたりで何が起きたかを出して終了コード 1。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

func main() {
	dbURL := flag.String("db", os.Getenv("DATABASE_URL"), "postgres の接続 URL（既定は DATABASE_URL）")
	dir := flag.String("dir", "migrations", "migration のディレクトリ")
	timeout := flag.Duration("timeout", 20*time.Minute, "全体の待ち時間")
	flag.Parse()

	if *dbURL == "" {
		fmt.Fprintln(os.Stderr, "migrate: -db か DATABASE_URL が要ります")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	pool, err := pgxpool.New(ctx, *dbURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "migrate: 接続できません: %v\n", err)
		os.Exit(1)
	}
	defer pool.Close()

	files, err := store.MigrationFiles(*dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "migrate: %v\n", err)
		os.Exit(1)
	}

	start := time.Now()
	if err := store.RunMigrations(ctx, pool, *dir); err != nil {
		report(err, *dir)
		os.Exit(1)
	}
	fmt.Printf("migrate: %d 本を本番と同じ経路（store.RunMigrations）で適用しました（%.1f 秒）\n",
		len(files), time.Since(start).Seconds())
}

// report は失敗を GitHub Actions の注記の形でも出す。RunMigrations のエラーは
// `apply migration "NNN_x.sql": …` の形でファイル名を含む。
func report(err error, dir string) {
	msg := err.Error()
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		if pg.Detail != "" {
			msg += " / detail: " + pg.Detail
		}
		if pg.Hint != "" {
			msg += " / hint: " + pg.Hint
		}
		if pg.Where != "" {
			msg += " / where: " + pg.Where
		}
		if pg.Position > 0 {
			if line := lineOf(err, dir, int(pg.Position)); line > 0 {
				msg += fmt.Sprintf(" / %d 行目", line)
			} else {
				msg += fmt.Sprintf(" / ファイル先頭から %d 文字目", pg.Position)
			}
		}
	}
	fmt.Fprintf(os.Stderr, "migrate: 失敗しました（本番の起動でも api はここで止まります）: %s\n", msg)
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		fmt.Printf("::error title=migration の適用に失敗::%s\n", msg)
	}
}

var applyErr = regexp.MustCompile(`apply migration "([^"]+)"`)

// lineOf は PostgreSQL の位置（1 始まり・文字単位。1 ファイルを 1 つの問い合わせ
// として送るので、ファイルの先頭から数えた位置になる）を行番号に直す。
func lineOf(err error, dir string, pos int) int {
	m := applyErr.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	b, rerr := os.ReadFile(filepath.Join(dir, m[1]))
	if rerr != nil {
		return 0
	}
	r := []rune(string(b))
	if pos > len(r) {
		return 0
	}
	return strings.Count(string(r[:pos-1]), "\n") + 1
}
