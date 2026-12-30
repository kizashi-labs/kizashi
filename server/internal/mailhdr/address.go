package mailhdr

import (
	"net/mail"
	"strings"
)

// 送信元アドレスには 2 つの書式がある。**同じ値を両方に使うと壊れる。**
//
//	エンベロープ (SMTP の MAIL FROM コマンドの引数)   soc@example.com
//	ヘッダ       (RFC 5322 の From:)                  Kizashi <soc@example.com>
//
// 実際に壊れた（2026-09-17〜09-23、検証 EC2）。`SMTP_FROM` に
// `Kizashi <soc@example.com>` が入っていて、日次ダイジェストが
// 7 日連続で配送に失敗していた:
//
//	MAIL FROM失敗: 555 5.5.2 Syntax error, cannot decode response
//
// **MAIL FROM は裸のアドレスしか受け取らない。**`表示名 <addr>` はヘッダ用の
// 書式で、SMTP のコマンド引数としては構文違反。
//
// 同じ時刻に SOC デイリーブリーフィングは**成功していた**。同じ smtpx.Send、
// 同じホスト、同じ宛先、9 秒差。違いは `BRIEFING_EMAIL_FROM` が裸だったこと
// だけ。設定値の書式以外に差が無く、それが原因の証拠になった。
//
// ★ヘッダ側にも同じ値が流れている。`fmt.Sprintf("From: EDR Platform <%s>", from)`
// に `Kizashi <addr>` を入れると
//
//	From: EDR Platform <Kizashi <soc@example.com>>
//
// になる。MAIL FROM が先に落ちるので**この壊れは表に出ていなかった**。
// エンベロープだけ直すと、症状が「届かない」から「届くが From が壊れている」に
// 変わる。後者のほうが気付けない。だから両方をここで扱う。

// Address は送信元の値からエンベロープに渡せる裸のアドレスを取り出す。
//
//	"Kizashi <a@b.example>"  →  "a@b.example"
//	"a@b.example"              →  "a@b.example"
//
// 解釈できなければ**入力をそのまま返す**。空文字を返さないのは、SMTP の
// MAIL FROM で空アドレスが「null sender」として正当に受理されてしまい、
// 設定ミスが配送成功に化けるため。そのまま渡せば 555 で落ち、理由がログに残る。
func Address(s string) string {
	s = Sanitize(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	if a, err := mail.ParseAddress(s); err == nil {
		return a.Address
	}
	return s
}

// Display は送信元の値に表示名が含まれていればそれを返す。無ければ空文字。
func Display(s string) string {
	s = Sanitize(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	if a, err := mail.ParseAddress(s); err == nil {
		return a.Name
	}
	return ""
}

// From は From ヘッダの値を組み立てる。
//
//	From("EDR Platform", "a@b.example")               →  "EDR Platform <a@b.example>"
//	From("EDR Platform", "Kizashi <a@b.example>")   →  "Kizashi <a@b.example>"
//
// **設定側の表示名を優先する。**運用者が `SMTP_FROM` に表示名を書いたなら、
// それは意図であって間違いではない。呼び出し側のリテラルは、表示名が
// 与えられていないときの既定として使う。
//
// アドレスを解釈できなかった場合は defaultName を付けずに値だけを返す。
// 壊れた値を `<>` で包むと、包んだこちらが壊したように見えるため。
func From(defaultName, s string) string {
	s = Sanitize(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	a, err := mail.ParseAddress(s)
	if err != nil {
		return s
	}
	name := a.Name
	if name == "" {
		name = Sanitize(strings.TrimSpace(defaultName))
	}
	if name == "" {
		return a.Address
	}
	return (&mail.Address{Name: name, Address: a.Address}).String()
}
