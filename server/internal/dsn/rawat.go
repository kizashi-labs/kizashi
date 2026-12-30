// Package dsn は DATABASE_URL の形について、繋ぐ前に分かる誤りを名指しします。
package dsn

import (
	"errors"
	"strings"
)

// CheckParsedHost は、**パーサが返したホスト名が壊れていないか**を見ます。
//
// **ホスト名に `@` は入りません。** 入っていれば credential 部の切り方が
// ずれた証拠で、原因はパスワードのエンコードしていない `@` です。
//
// **pgx v5.11.0 で pgconn.ParseConfig の区切り方が変わりました。** 同じ DSN を
// 両版に食わせた実測（2026-11-05）:
//
//	postgres://edr:P@ssw0rd@postgres:5432/db
//	  v5.10.0 → host=postgres          pass=P@ssw0rd   （最後の @ で分ける・寛容）
//	  v5.11.0 → host=ssw0rd@postgres   pass=P          （最初の @ で分ける・URL 仕様どおり）
//
//	postgres://edr:P%40ssw0rd@postgres:5432/db
//	  どちらも host=postgres pass=P@ssw0rd
//
// **放っておくと、原因から遠いところで壊れます。** ホスト名が
// `ssw0rd@postgres` になるので、出てくるのは名前解決の失敗です:
//
//	pg_dump: error: could not translate host name "ssw0rd@postgres" to address
//
// 検証環境で実際にこれが起きており（backup/dump_dsn_test.go の注記）、
// 2026-11-05 の時点でも検証 EC2 の DATABASE_URL は生の `@` を含んでいました。
//
// **DSN を自分で解釈しません。** 当初は credential 部の `@` を数える実装に
// していましたが、それはパーサの規則を書き写す作業で、2 通りの誤爆を出し
// ました（#1776 のレビュー指摘。クエリの `@`、key=value 形式のパスワードに
// 入った `://`）。**受け取るのは、呼び出し側が実際に繋ぐのに使うパーサの
// 結論**です。おかげで規則を推測せずに済み、pgx が寛容な版では何も断りません
// —— **動いている配備を、将来の版のために止めないため**です。
//
// **解釈できたかどうかも見ません。** 解釈の失敗は呼び出し側が自分の文脈で
// 報告するもので、ここで `nil` を返して「見たが問題なかった」と騙らない
// ようにしています（内部でもう一度 ParseConfig する作りだと、この形を
// 避けられませんでした）。
//
// **値は返しません。** エラーに載せるのは直し方だけで、ホスト名も
// パスワードも出しません（ログに秘密が残らないように）。
func CheckParsedHost(host string) error {
	if !strings.Contains(host, "@") {
		return nil
	}
	// `%40` を書式指定子に取られないよう errors.New で組む。
	return errors.New(
		"DATABASE_URL のパスワードにエンコードしていない `@` があるため、" +
			"ホスト名の切り出しがずれています。`@` を `%40` に置き換えてください" +
			"（このまま繋ぐと『名前を解決できません』という無関係に見える失敗になります）")
}
