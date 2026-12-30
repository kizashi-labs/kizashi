package dsn

import (
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// **パスワードを DSN に埋めない。** 埋めると percent-encode の規則に従う
// 必要があり、配備経路のどれもそれをしていなかった（走査で 20 行・8 ファイル。
// compose・スケール構成・監視・Helm・Ansible・Terraform の全部）。
//
// pgconn は PGPASSWORD を環境から読み、DSN の設定で上書きする形で混ぜる
// （`mergeSettings(defaultSettings, envSettings, connStringSettings)`、
// pgx v5.12.0 の pgconn/config.go:436）。つまり **DSN からパスワードを
// 外せば、環境変数の値がそのまま届き、encode が一切要らない。**
//
// ここで固定するのは「どんな文字でも素通しで届くこと」。埋めている限り、
// 配備側が次の規則を全部守る必要がある:
//
//	@        pgx v5.11 以降は最初の @ で切るので、ホスト名が壊れる
//	%XX      percent-decode され、**黙って別のパスワードになる**
//	/ ? #    authority がそこで終わり、ホストと DB が狂う
//	%(他)    「不正な percent 列」で解釈に失敗する
func TestThePasswordArrivesUntouchedViaPGPASSWORD(t *testing.T) {
	const dsnNoPassword = "postgres://edr@postgres:5432/edrplatform?sslmode=disable"
	for _, pw := range []string{
		"P@ssw0rd",     // DSN に埋めるとホスト名が壊れる（2026-11-06 の実機がこの形）
		"pa%40ss",      // DSN に埋めると `pa@ss` に復号される
		"a/b?c#d",      // DSN に埋めると authority が途中で終わる
		"100%",         // DSN に埋めると解釈に失敗する
		"plain",        // 記号なし
		"'quoted spc'", // key=value 形式では引用が要る形
	} {
		t.Setenv("PGPASSWORD", pw)
		cfg, err := pgconn.ParseConfig(dsnNoPassword)
		if err != nil {
			t.Errorf("pw=%q: 解釈できない: %v", pw, err)
			continue
		}
		if cfg.Password != pw {
			t.Errorf("pw=%q: 届いたのは別の値（長さ %d → %d）", pw, len(pw), len(cfg.Password))
		}
		if cfg.Host != "postgres" || cfg.Port != 5432 || cfg.User != "edr" || cfg.Database != "edrplatform" {
			t.Errorf("pw=%q: 接続先が崩れた host=%q port=%d user=%q db=%q",
				pw, cfg.Host, cfg.Port, cfg.User, cfg.Database)
		}
	}
}

// **DSN に書いたパスワードは環境変数より強い。** 入れ替えの途中で両方あっても
// 配備側の意図（DSN）が勝つので、順序を誤っても黙って別のパスワードで
// 繋ぎに行くことはない。
func TestTheDSNStillWinsOverTheEnvironment(t *testing.T) {
	t.Setenv("PGPASSWORD", "from-env")
	cfg, err := pgconn.ParseConfig("postgres://edr:from-dsn@postgres:5432/db")
	if err != nil {
		t.Fatalf("解釈できない: %v", err)
	}
	if cfg.Password != "from-dsn" {
		t.Errorf("DSN が勝つべきです: 長さ %d", len(cfg.Password))
	}
}
