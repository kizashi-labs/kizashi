// Package secretfield decides, from a field's name alone, whether its value is
// a credential that must never be stored or returned in the clear.
//
// **名前で決めるのが肝である。** 以前この判定は 2 か所に分かれていた:
//
//	handlers/notification_secrets.go  通知チャンネルの config（項目名で判定）
//	middleware/audit_log.go           監査ログの本文（**経路名**で判定）
//
// 後者は経路の列挙だったので、秘密を運ぶ経路が増えるたびに漏れた。
// **実測 (2026-12-02、検証 EC2)**: `audit_logs.request_body` の 13 行に本物の
// 秘密が平文で入っていた —— `/api/v1/settings` ×4（`enrollment_token` 36 文字 =
// いま有効な登録トークンそのもの）、`/api/v1/users` ×1（利用者のパスワード
// 19 文字）、`/api/v1/admin/notifications*` ×8（`smtp_password`）。
// どの経路も `sensitiveAuditPath`（`/auth/` を含む、または `password` を含む）に
// 当たらない。**`/users` は本文に `password` があるのに、経路名に無いので
// 素通りしていた。**
//
// 監査ログは既定で消えない（`data_retention_cleaner` の監査保持は 0 日 =
// 消さない）ので、**平文は無期限に残る**。
//
// だから一覧は 1 つにして、**項目名**で判定する。新しい経路が増えても、
// 項目名が同じなら網にかかる。
package secretfield

import "strings"

// names — 値を返してはいけない項目名。
//
// **前方一致でも後方一致でもなく「含む」で見ます。** 綴りは `password` /
// `smtp_password` / `api_key` / `webhook_secret` と揺れており、
// 一覧に足し忘れた綴りが素通りするのがいちばん怖い形です。
var names = []string{
	"password", "secret", "token", "api_key", "apikey", "credential",
	// **`_key` で終わる綴りは、その場の資格情報です。**
	//
	// PagerDuty の `routing_key` が `password` にも `api_key` にも一致せず、
	// 抜けていました（2026-09-06、`testChannelPagerDuty` を読んで発見）。
	// **これを持つ人は誰でもインシデントを起こせます。**
	//
	// `api_key` / `routing_key` / `integration_key` / `service_key` を
	// まとめて拾います。上の `api_key` と重なりますが、**残してあります**
	// —— 一覧は読む人のためのもので、綴りが列挙されている方が
	// 「何が秘密とみなされるか」が伝わります。
	"_key",
}

// Name は、その項目名が秘密を持つかを返す。
//
// ★**過剰に伏せる向きに外れます。** `enrollment_token_legacy_until` は
// 日時であって秘密ではないが、`token` を含むので伏せられる。値は `settings`
// 表から読めるので失うものは無く、**例外の一覧を足すと「一覧が追随しない」
// 側の罠に戻る**ので、そのままにしてあります。
func Name(key string) bool {
	k := strings.ToLower(key)
	for _, s := range names {
		if strings.Contains(k, s) {
			return true
		}
	}
	return webhookURLKey(k)
}

// webhookURLKey — その URL が「送り先のリンク」ではなく「鍵」か。
//
// **Slack / Teams / 汎用 webhook は経路の中に秘密を埋めます:**
//
//	https://hooks.slack.com/services/T0000/B0000/XXXXXXXXXXXXXXXXXXXXXXXX
//	                                             ^^^^ これを持つ人は誰でも投稿できる
//
// 実測 (2026-09-06、検証EC2): `CSPM 検証` チャンネルの `webhook_url` が
// 平文で返っていました。`password` にも `secret` にも一致しないためです。
//
// **`url` を含むもの全部にはしません。** PagerDuty の `server_url` /
// `client_url` は画面へのリンクで、鍵ではありません。伏せると運用者が
// 何を設定したか分からなくなります —— ここは元からそう決まっており、
// 検査 (`TestTheSecretKeysAreRecognisedByAnySpelling`) も残してあります。
//
// 素の `url` は鍵として扱います。**`dispatcher.go` が
// `required("webhook_url", "url")` と書いており、3 種類すべてで
// webhook URL の別綴りとして受理されるためです。** 以前この検査は
// 「素の `url` は秘密ではない」と主張していましたが、その別綴りを
// 見落としていました。
func webhookURLKey(k string) bool {
	return k == "url" || strings.Contains(k, "hook_url")
}

// Redacted は、秘密が「設定されている」ことだけを伝える印。
//
// **空文字にしてはいけません。** 空だと画面が「未設定」と読み、運用者は
// 入れ直そうとします —— そして `handlers.PreserveSecrets` が無ければ、
// 入れ直すまでのあいだ本当に消えます。
const Redacted = "__set__"
