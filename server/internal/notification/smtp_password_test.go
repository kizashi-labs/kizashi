package notification

import "testing"

// 検証環境で実際に起きた形: Google の発行画面の表示どおり空白入りで保存され、
// 535 BadCredentials が返り続けた。長さ 19 (= 16 + 空白3)。
func TestNormalizeSMTPPassword(t *testing.T) {
	cases := []struct {
		name     string
		host     string
		password string
		want     string
	}{
		{"Gmail・表示どおりの空白入り", "smtp.gmail.com", "abcd efgh ijkl mnop", "abcdefghijklmnop"},
		{"Gmail・ホスト名の大小は問わない", "SMTP.GMAIL.COM", "abcd efgh ijkl mnop", "abcdefghijklmnop"},
		{"googlemail", "smtp.googlemail.com", "abcd efgh ijkl mnop", "abcdefghijklmnop"},
		{"Gmail・既に詰めてある", "smtp.gmail.com", "abcdefghijklmnop", "abcdefghijklmnop"},

		// **ここを緩めないこと。** 空白を含むパスワードを許す SMTP サーバは
		// 実在し、一律で詰めると静かに認証を壊す。
		{"別のサーバは触らない", "mail.aryeh.co.jp", "abcd efgh ijkl mnop", "abcd efgh ijkl mnop"},
		{"Gmail でも形が違えば触らない", "smtp.gmail.com", "correct horse battery staple", "correct horse battery staple"},
		{"Gmail でも数字混じりは触らない", "smtp.gmail.com", "abcd efgh ijkl mn0p", "abcd efgh ijkl mn0p"},
		{"前後の空白も落とさない", "smtp.gmail.com", " abcdefghijklmnop ", " abcdefghijklmnop "},
		{"空", "smtp.gmail.com", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeSMTPPassword(tc.host, tc.password); got != tc.want {
				t.Errorf("NormalizeSMTPPassword(%q, %q) = %q, want %q", tc.host, tc.password, got, tc.want)
			}
		})
	}
}
