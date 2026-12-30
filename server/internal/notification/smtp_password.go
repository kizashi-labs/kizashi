package notification

import "github.com/edr-platform/server/internal/smtpx"

// NormalizeSMTPPassword は smtpx.NormalizePassword への委譲。
//
// 実体は internal/smtpx へ移した（SMTP 送信を 1 箇所に集める作業の一部）。
// **呼び出し側と検査がこの名前を使っているので、名前は残す。** 中身を移した
// ことに気づかずに片方だけ直す、という形を避けるため。
func NormalizeSMTPPassword(host, password string) string {
	return smtpx.NormalizePassword(host, password)
}
