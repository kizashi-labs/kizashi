// Package smtpx は、この製品の SMTP 送信を 1 箇所に集めるための葉パッケージ。
//
// 2026-09-06 に数えたところ、**SMTP 送信の実装が 9 個**あった（#1027 で歯止めを
// 置いた）。振る舞いが揃っておらず、それが実害になっている:
//
//   - テスト送信が別実装で、Google の表示どおり空白入りで貼られたアプリ
//     パスワードを落とさず 535 になった（#1003）
//   - SOC デイリーブリーフィングは 3 つ目の実装で、STARTTLS のフォールバックも
//     空白の正規化も持たない
//
// **寄せるときに黙って安全性を下げないこと。** 9 個のうち緩和を持つのは
// `notification/email.go` と `api/handlers/settings_handler.go` の 2 つで、
// 残り 7 個は持たない:
//
//	InsecureSkipVerify      証明書を検証しない
//	STARTTLS 失敗時の平文再接続  資格情報が平文で流れる
//
// 素直に「実証済みの経路へ寄せる」と、**7 箇所の TLS 検証が消え、平文送信への
// 降格が起きる**。どちらも呼び出し側が明示したときだけ有効にする。既定は安全側。
//
// ★逆向きの失敗も 1 度やった（2026-09-07）。STARTTLS を**無条件に試みる**形に
// したところ、STARTTLS を提供しないサーバへ送れなくなった。**「安全側の既定」を
// 「常に厳しくする」と読み違えると、動いていたものを壊す。**
package smtpx

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/mailhdr"
)

// Config は 1 回の送信に必要な接続情報。
type Config struct {
	Host string
	Port string // 空なら 587
	User string
	Pass string

	// InsecureSkipVerify — 証明書を検証しない。**既定は false（検証する）。**
	//
	// `notification` 経路が歴史的に true で動いており、多様な SMTP サーバの
	// 証明書事情に対応するための意図的な設定（G402 / P1-2b backlog）。
	// **新しい呼び出し側が真似する必要はない。**
	InsecureSkipVerify bool

	// AllowPlaintextFallback — STARTTLS に失敗したら平文で張り直す。
	// **既定は false。**
	//
	// これを true にすると、STARTTLS が失敗した接続で**資格情報が平文で流れる**。
	// Go の crypto/tls は DHE を実装しておらず、DHE しか出さないサーバ
	// （国内の共有ホスティングに実在する）へはこれが唯一の経路なので残して
	// あるが、既定にはしない。
	AllowPlaintextFallback bool
}

func (c Config) port() string {
	if c.Port == "" {
		return "587"
	}
	return c.Port
}

// Send はメッセージ全体（ヘッダ込み）を送る。
func Send(cfg Config, from string, to []string, msg []byte) error {
	if cfg.Host == "" {
		return fmt.Errorf("SMTP ホストが設定されていません")
	}
	if len(to) == 0 {
		return fmt.Errorf("宛先が指定されていません")
	}
	// Gmail のアプリパスワードは発行画面が空白区切りで表示する。詳細は
	// normalize.go。**ここが唯一の合流点なので、正規化はここに置く。**
	pass := NormalizePassword(cfg.Host, cfg.Pass)

	addr := cfg.Host + ":" + cfg.port()
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: cfg.Host,
		//nolint:gosec // 既定は false。true は呼び出し側が明示したときだけ。
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}

	c, err := dial(cfg, addr, tlsCfg)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()

	if cfg.User != "" && pass != "" {
		// **平文フォールバックを許した接続では、標準の smtp.PlainAuth が
		// 「unencrypted connection」で拒否する。** その形でだけ自前の
		// PLAIN を使う。TLS が張れている通常経路では標準実装を使う。
		var auth smtp.Auth = smtp.PlainAuth("", cfg.User, pass, cfg.Host)
		if cfg.AllowPlaintextFallback {
			auth = &plainAuthAnyConn{user: cfg.User, pass: pass}
		}
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("SMTP認証失敗: %w", err)
		}
	}

	// **エンベロープは裸のアドレスだけ。** SMTP_FROM に
	// `Kizashi <addr>` のようなヘッダ書式が入っていると、Gmail は
	// `555 5.5.2 Syntax error` を返す。検証 EC2 で日次ダイジェストが
	// 7 日連続で配送に失敗した実害がある。詳細は mailhdr/address.go。
	//
	// 呼び出し側は 10 箇所あり、うち 6 箇所が env から読んだ値をそのまま
	// 渡す。**直すなら全経路が必ず通るここ**で、呼び出し側を数えて回る
	// 形にしない。
	if err := c.Mail(mailhdr.Address(from)); err != nil {
		return fmt.Errorf("MAIL FROM失敗: %w", err)
	}
	// RCPT TO も同じ構文規則。宛先は DB・env の両方から来るので、
	// 表示名つきで入ってくる経路を塞げない。エラー文言には**元の値**を
	// 出す（正規化後を出すと、設定に書いた文字列で grep できなくなる）。
	for _, r := range to {
		if err := c.Rcpt(mailhdr.Address(r)); err != nil {
			return fmt.Errorf("RCPT TO失敗 (%s): %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA失敗: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("メール書き込み失敗: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("メール送信完了失敗: %w", err)
	}
	return c.Quit()
}

// dial は 465 なら暗黙 TLS、それ以外は STARTTLS で接続する。
func dial(cfg Config, addr string, tlsCfg *tls.Config) (*smtp.Client, error) {
	if cfg.port() == "465" {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", addr, tlsCfg)
		if err != nil {
			return nil, fmt.Errorf("SMTPS接続に失敗: %w", err)
		}
		c, err := smtp.NewClient(conn, cfg.Host)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("SMTPクライアント作成失敗: %w", err)
		}
		return c, nil
	}

	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("SMTP接続に失敗: %w", err)
	}
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SMTPクライアント作成失敗: %w", err)
	}

	// **サーバが STARTTLS を出さないなら、試みない。**
	//
	// 2026-09-07 に入れた回帰: ここを無条件に試みる形にしたところ、STARTTLS を
	// 提供しない SMTP サーバ（社内・開発用のリレー、検査のスタブ）へ
	// **送れていたものが送れなくなった**。移行前の実装はどれも
	// `c.Extension("STARTTLS")` で出しているかを先に見ていた。
	//
	// 出しているのに失敗した場合は別で、そちらは下で扱う（平文へ落とすかは
	// AllowPlaintextFallback 次第）。**「出していない」と「出したが失敗した」を
	// 同じ扱いにしない。**
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return c, nil
	}

	if err := c.StartTLS(tlsCfg); err != nil {
		if !cfg.AllowPlaintextFallback {
			_ = c.Close()
			return nil, fmt.Errorf("STARTTLS失敗: %w", err)
		}
		// **TLS ハンドシェイクの途中で失敗した接続は使い回せない。**
		// 張り直す。ここから先、資格情報は平文で流れる。
		slog.Warn("STARTTLS に失敗したため平文で張り直します。**資格情報が平文で流れます**",
			"host", cfg.Host, "error", err)
		_ = c.Close()
		conn2, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			return nil, fmt.Errorf("SMTP再接続に失敗: %w", err)
		}
		c, err = smtp.NewClient(conn2, cfg.Host)
		if err != nil {
			_ = conn2.Close()
			return nil, fmt.Errorf("SMTPクライアント再作成失敗: %w", err)
		}
	}
	return c, nil
}

// SendText はプレーンテキストのメールを組み立てて送る。
func SendText(cfg Config, fromHeader, from string, to []string, subject, body string) error {
	return Send(cfg, from, to, build(fromHeader, to, subject, "text/plain", body))
}

// SendHTML は HTML のメールを組み立てて送る。
func SendHTML(cfg Config, fromHeader, from string, to []string, subject, body string) error {
	return Send(cfg, from, to, build(fromHeader, to, subject, "text/html", body))
}

func build(fromHeader string, to []string, subject, contentType, body string) []byte {
	var b strings.Builder
	b.WriteString("From: " + fromHeader + "\r\n")
	b.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: " + contentType + "; charset=UTF-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return []byte(b.String())
}

// plainAuthAnyConn は PLAIN を TLS の有無に関わらず送る。
//
// 標準の smtp.PlainAuth は非 TLS 接続（localhost 以外）で
// "unencrypted connection" を返す。平文フォールバックを許した経路でだけ使う。
type plainAuthAnyConn struct{ user, pass string }

func (a *plainAuthAnyConn) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a *plainAuthAnyConn) Next([]byte, bool) ([]byte, error) { return nil, nil }
