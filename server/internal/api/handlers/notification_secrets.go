package handlers

import "github.com/edr-platform/server/internal/secretfield"

// **通知チャンネルの `config` には資格情報が平文で入ります。**
//
// 実測 (2026-09-04、検証EC2): `TEST-Mail` の `smtp_password` に、この
// プラットフォームの `ADMIN_PASSWORD` と**同じ値**が入っていました。
// `GET /api/v1/notifications/channels` は `config` をそのまま返しており、
// このルートには `adminMiddleware()` が付いていなかったので、**読み取り
// 専用の viewer でも管理者パスワードを取得できる**状態でした。
//
// 直し方は2つ要ります:
//
//	ルートを admin 限定にする      誰が読めるか
//	応答から秘密を落とす           読めた人に何を渡すか
//
// 片方だけだと、admin の画面・ブラウザ履歴・プロキシのログに平文が残り
// 続けます。**「権限がある」と「見せてよい」は別の問い**です。

// SecretConfigKey は、そのキーが秘密を持つかを返す。
//
// ★**一覧の本体は `internal/secretfield` にあります。** 同じ問いを監査ログの
// middleware も聞くので（本文の項目名を伏せる）、綴りの一覧が 2 つあると
// 片方に足し忘れたときに片方だけ漏れます。ここは呼び名を残すだけの薄い層です。
func SecretConfigKey(key string) bool { return secretfield.Name(key) }

// RedactedSecret は、秘密が「設定されている」ことだけを伝える印。
//
// **空文字にしてはいけません。** 空だと画面が「未設定」と読み、運用者は
// 入れ直そうとします —— そして下の PreserveSecrets が無ければ、入れ直す
// までのあいだ本当に消えます。
const RedactedSecret = secretfield.Redacted

// RedactChannelConfig は応答用に秘密を伏せた写しを返す。
//
// 元の map は変更しません。**同じ map を返して呼び出し側で書き換えると、
// 応答に伏せた値が保存側にも回ります。**
func RedactChannelConfig(config map[string]string) map[string]string {
	if config == nil {
		return nil
	}
	out := make(map[string]string, len(config))
	for k, v := range config {
		if SecretConfigKey(k) && v != "" {
			out[k] = RedactedSecret
			continue
		}
		out[k] = v
	}
	return out
}

// PreserveSecrets は、入ってきた config に無い（または伏せ字のままの）
// 秘密を、保存済みの値で埋め直す。
//
// **`UpdateChannel` は config を丸ごと置き換えます。** 画面はパスワード欄を
// 決して事前入力しないので、名前だけ直して保存すると**パスワードが静かに
// 消えます** —— 次の通知で 535 になるまで誰も気づきません。伏せ字を
// 返すようにした以上、伏せ字が戻ってきたときに元の値へ復元する側も
// 同時に要ります。
func PreserveSecrets(incoming, existing map[string]string) map[string]string {
	if incoming == nil {
		incoming = map[string]string{}
	}
	for k, old := range existing {
		if !SecretConfigKey(k) || old == "" {
			continue
		}
		if v, ok := incoming[k]; !ok || v == "" || v == RedactedSecret {
			incoming[k] = old
		}
	}
	return incoming
}
