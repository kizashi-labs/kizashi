package email

import "os"

// SMTP の資格情報の環境変数名は、この repo に **3組** ある。
//
//	SMTP_USERNAME / SMTP_PASSWORD   internal/email（招待・再設定・確認）と
//	                                 notification/email_notifier（アラート通知）
//	SMTP_USER     / SMTP_PASS        cmd/api の Email MFA (OTP) 送信
//	BRIEFING_SMTP_*                  SOC デイリーブリーフィング専用。空なら上の
//	                                 共通の組を使う（briefing_env.go）
//
// **綴りが違うだけで、指しているものは同じ**なので、片方だけ設定すると
// 「招待メールは届くのに MFA のワンタイムコードだけ届かない」のような、
// 半分だけ動く状態になる。しかも設定した側からは区別がつかない
// —— どちらもホストは同じで、AUTH に空の資格情報を送るだけだから。
//
// `.env.example` は長らく `SMTP_USER` / `SMTP_PASS` を勧めていたので、
// **例に従った環境では `internal/email` 側が資格情報なしで動いていた。**
//
// 名前を1つに寄せる代わりに、どちらの綴りでも読めるようにする。既存の
// 環境変数を無効にすると、いま動いているものを黙って壊すため。

// SMTPUsernameFromEnv は SMTP_USERNAME を優先し、無ければ SMTP_USER を返す。
func SMTPUsernameFromEnv() string {
	if v := os.Getenv("SMTP_USERNAME"); v != "" {
		return v
	}
	return os.Getenv("SMTP_USER")
}

// SMTPPasswordFromEnv は SMTP_PASSWORD を優先し、無ければ SMTP_PASS を返す。
func SMTPPasswordFromEnv() string {
	if v := os.Getenv("SMTP_PASSWORD"); v != "" {
		return v
	}
	return os.Getenv("SMTP_PASS")
}
