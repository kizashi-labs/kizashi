package email

import "os"

// BriefingSMTP は SOC デイリーブリーフィングとダークウェブの警報メールを
// 送るときの SMTP の設定です。
type BriefingSMTP struct {
	Host string
	Port string
	User string
	Pass string
	From string
}

// BriefingSMTPFromEnv は、BRIEFING_SMTP_HOST が設定されていれば BRIEFING_SMTP_* の
// 組を、空なら共通の SMTP_* の組を返します。
//
// **接続先と資格情報は必ず同じ組から取ります。** 項目ごとに補うと、
// BRIEFING_SMTP_HOST だけを別のサーバにした配備で、共通のパスワードを
// そのサーバへ送ってしまいます。資格情報の要らない中継を指している配備も
// あり得るので、専用の組で User / Pass が空なら空のまま返します。
//
// BRIEFING_SMTP_PORT だけが設定されていても専用の組とは見なしません
// （docker-compose.yml は未設定でも 587 を渡します）。
//
// 差出人（BRIEFING_EMAIL_FROM）は秘密ではないので、どちらの組でも優先します。
//
// 実測 (2026-12-29): 共通の SMTP_PASSWORD は新しいアプリパスワードに替わって
// いたのに、BRIEFING_SMTP_PASS が古いままで、毎朝のブリーフィングだけが
// 534 で拒否されていました。
func BriefingSMTPFromEnv() BriefingSMTP {
	c := BriefingSMTP{
		Host: os.Getenv("BRIEFING_SMTP_HOST"),
		Port: os.Getenv("BRIEFING_SMTP_PORT"),
		User: os.Getenv("BRIEFING_SMTP_USER"),
		Pass: os.Getenv("BRIEFING_SMTP_PASS"),
		From: os.Getenv("BRIEFING_EMAIL_FROM"),
	}
	if c.Host == "" {
		c.Host = os.Getenv("SMTP_HOST")
		c.Port = os.Getenv("SMTP_PORT")
		c.User = SMTPUsernameFromEnv()
		c.Pass = SMTPPasswordFromEnv()
		if c.From == "" {
			c.From = os.Getenv("SMTP_FROM")
		}
	}
	if c.Port == "" {
		c.Port = "587"
	}
	if c.From == "" {
		c.From = c.User
	}
	return c
}

// BriefingEmailEnabled は、ブリーフィングのメールが実際に送られる設定かを返します。
// 宛先だけでは送れません（WithEmail は接続先と宛先の両方を求めます）。
func BriefingEmailEnabled() bool {
	return os.Getenv("BRIEFING_EMAIL_TO") != "" && BriefingSMTPFromEnv().Host != ""
}
