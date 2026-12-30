package dsn

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// **断るのは、いま使うパーサがホストを壊したときだけ。**
//
// これを「生の `@` があれば断る」と書くと、版によって期待が逆になる:
//
//	postgres://edr:P@ssw0rd@postgres:5432/db
//	  pgx v5.10.0 → host=postgres        （壊れない。断ってはいけない）
//	  pgx v5.11.0 → host=ssw0rd@postgres （壊れる。断たなければいけない）
//
// **動いている配備を将来の版のために止めない**のが要点なので、固定するのは
// 「pgconn の結論と、こちらの判定が一致していること」。版が上がれば期待は
// 自動的に移り、このテストは書き換え不要で意味を保つ。
func TestItRefusesExactlyWhenTheParserManglesTheHost(t *testing.T) {
	for _, d := range []string{
		"postgres://edr:P@ssw0rd@postgres:5432/edrplatform?sslmode=disable",
		"postgres://edr:P%40ssw0rd@postgres:5432/edrplatform",
		"postgresql://edr:P@ssw0rd@postgres:5432/db",
		"postgres://edr:simple@db.internal:6432/edrplatform",
		"postgres://edr@postgres:5432/db",
		// 以下は #1776 のレビューが挙げた形。どちらも pgconn は解釈でき、
		// 当初の「@ を数える」実装はこれを誤って弾いていた。
		"postgres://edr:p@postgres?application_name=alice@work",
		"host=postgres user=edr password='proto://a@b@c' dbname=edrplatform",
	} {
		cfg, err := pgconn.ParseConfig(d)
		if err != nil {
			t.Fatalf("前提が崩れました（pgconn が解釈できない）%q: %v", d, err)
		}
		mangled := strings.Contains(cfg.Host, "@")
		refused := CheckParsedHost(cfg.Host) != nil
		if mangled != refused {
			t.Errorf("%q: pgconn host=%q（壊れた=%v）なのに 断った=%v",
				d, cfg.Host, mangled, refused)
		}
	}
}

// **直し方が書かれていること。** 「不正です」だけでは運用者が動けない。
// 出てくるのが名前解決の失敗なので、`%40` に辿り着く手掛かりがここにしかない。
func TestTheRemedyIsNamed(t *testing.T) {
	err := CheckParsedHost("ssw0rd@postgres")
	if err == nil {
		t.Fatal("壊れたホスト名を通してしまいました")
	}
	for _, want := range []string{"%40", "@"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("エラーに %q がありません: %v", want, err)
		}
	}
}

// 壊れていないホスト名を弾かないこと。
func TestAHealthyHostPasses(t *testing.T) {
	for _, h := range []string{"postgres", "db.internal", "", "/var/run/postgresql"} {
		if err := CheckParsedHost(h); err != nil {
			t.Errorf("host=%q を弾きました: %v", h, err)
		}
	}
}

// **ホスト名もパスワードもエラーに載せないこと。** ログに秘密が残る。
func TestTheErrorDoesNotLeakTheValues(t *testing.T) {
	err := CheckParsedHost("S3cr3t@postgres")
	if err == nil {
		t.Fatal("壊れたホスト名を通してしまいました")
	}
	if strings.Contains(err.Error(), "S3cr3t") {
		t.Errorf("エラーに値が出ています: %v", err)
	}
}
