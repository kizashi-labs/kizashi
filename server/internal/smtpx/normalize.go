package smtpx

import (
	"regexp"
	"strings"
)

// Google のアプリパスワード発行画面は 16 文字を `abcd efgh ijkl mnop` と
// **4文字ずつ空白で区切って表示します**。そのまま貼ると Gmail は
//
//	535 5.7.8 Username and Password not accepted
//
// を返します —— AUTH PLAIN は受け取ったバイト列をそのまま照合するので、
// 空白入りは「別のパスワード」だからです。**返るエラーは資格情報が丸ごと
// 間違っているときと同一で、区別がつきません。** 実際に検証環境で、値を
// 入れ直した後も同じ 535 が返り続けました（長さ 19 = 16 + 空白3）。
//
// 画面の表示どおりに貼るのは運用者の誤りではないので、送信側で吸収します。

// gmailAppPassword — Google が表示する形そのもの。**この形にだけ効かせます。**
// 「空白を含む SMTP パスワードは一律で詰める」にはしません。空白を含む
// パスワードを許す SMTP サーバは実在し、そちらを静かに壊すからです。
var gmailAppPassword = regexp.MustCompile(`^[A-Za-z]{4} [A-Za-z]{4} [A-Za-z]{4} [A-Za-z]{4}$`)

// NormalizeSMTPPassword は、Gmail のホスト宛に Google の表示形式のまま
// 渡されたアプリパスワードから区切りの空白を落とす。
//
// それ以外は**一切変更しません**（前後の空白も含めて）。
func NormalizePassword(host, password string) string {
	if !gmailAppPassword.MatchString(password) {
		return password
	}
	h := strings.ToLower(host)
	if !strings.Contains(h, "gmail.com") && !strings.Contains(h, "googlemail.com") {
		return password
	}
	return strings.ReplaceAll(password, " ", "")
}
