// Package urlredact は、HTTP クライアントのエラーから送信先 URL の秘密の部分を落とす。
//
// ## なぜ要るか
//
// `http.Client.Do` / `http.Post` が返すエラーは `*url.Error` で、`Error()` は
//
//	Post "https://hooks.slack.com/services/T…/B…/<トークン>": context deadline exceeded
//
// のように**送信先の URL を丸ごと含む**。Slack・Teams の受信 webhook は URL そのものが
// 書き込みの鍵で、汎用 webhook も URL のパスやクエリに鍵を載せることが多い。
// それを `%w` で包んでログや配信記録に出すと、秘密がログに残る。
//
// 実測 (2026-12-04, 検証EC2): 通知の Slack 送信が時間切れになり、api のログに
// webhook URL がそのまま 1 行出た（台帳 P4-18 の実機確認で見つけた）。
//
// ## どう落とすか
//
// URL は `scheme://host/…` まで縮める（どこへ送ろうとしたかは残し、パス・クエリ・
// フラグメント・userinfo は捨てる）。**`errors.Is(err, context.DeadlineExceeded)` などは
// 効いたまま**にする —— 呼び手が時間切れを見分けているので、包み直しで原因を
// 失わせない。
package urlredact

import (
	"errors"
	"net/url"
	"strings"
)

// Err は err の中の `*url.Error` の URL を伏せたエラーを返す。`*url.Error` を
// 含まないエラー・nil はそのまま返す。
func Err(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	short := URL(ue.URL)
	// client.Do / http.Post は *url.Error をそのまま返すので、ほとんどはここ。
	if direct, ok := err.(*url.Error); ok { //nolint:errorlint // 直接の型だけを差し替える
		return &url.Error{Op: direct.Op, URL: short, Err: direct.Err}
	}
	// 包まれている場合: 文言から URL を消し、原因の連鎖は *url.Error の中身へ繋ぐ。
	return &redacted{msg: strings.ReplaceAll(err.Error(), ue.URL, short), cause: ue.Err}
}

// URL は URL を `scheme://host/…` に縮める。解釈できなければ全体を伏せる。
func URL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<URL 伏せ>"
	}
	out := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		out += "/…"
	}
	return out
}

type redacted struct {
	msg   string
	cause error
}

func (r *redacted) Error() string { return r.msg }
func (r *redacted) Unwrap() error { return r.cause }
