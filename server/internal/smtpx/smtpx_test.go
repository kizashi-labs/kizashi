package smtpx

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"
)

// fakeSMTP は最小限の SMTP サーバ。EHLO の応答に STARTTLS を含めるかを選べる。
//
// **検査の要点はここ。** 「STARTTLS を出さないサーバ」を再現できないと、
// 2026-09-07 に入れた回帰（無条件に STARTTLS を試みて送れなくなる）は
// 検査に映らない。
type fakeSMTP struct {
	offerSTARTTLS bool

	mu       sync.Mutex
	gotFrom  string
	gotRcpt  []string
	gotData  string
	authSeen bool
}

func (f *fakeSMTP) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		r := bufio.NewReader(conn)
		w := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }

		w("220 fake ESMTP")
		inData := false
		var data strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")

			if inData {
				if line == "." {
					inData = false
					f.mu.Lock()
					f.gotData = data.String()
					f.mu.Unlock()
					w("250 ok")
					continue
				}
				data.WriteString(line + "\n")
				continue
			}

			switch {
			case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
				if f.offerSTARTTLS {
					w("250-fake")
					w("250 STARTTLS")
				} else {
					w("250 fake")
				}
			case strings.HasPrefix(line, "AUTH"):
				f.mu.Lock()
				f.authSeen = true
				f.mu.Unlock()
				w("235 ok")
			case strings.HasPrefix(line, "MAIL FROM:"):
				f.mu.Lock()
				f.gotFrom = line
				f.mu.Unlock()
				w("250 ok")
			case strings.HasPrefix(line, "RCPT TO:"):
				f.mu.Lock()
				f.gotRcpt = append(f.gotRcpt, line)
				f.mu.Unlock()
				w("250 ok")
			case line == "DATA":
				inData = true
				w("354 go ahead")
			case line == "QUIT":
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()

	return ln.Addr().String()
}

// TestSendToServerWithoutSTARTTLS は 2026-09-07 の回帰を止める。
//
// 移行前の実装はどれも `c.Extension("STARTTLS")` で**サーバが出しているかを
// 先に見て**いた。smtpx を無条件に試みる形にしたところ、STARTTLS を提供しない
// SMTP サーバ（社内・開発用のリレー、検査のスタブ）へ**送れていたものが
// 送れなくなった**。CI の internal/reports が捕まえた。
//
// **「安全側の既定」を「常に厳しくする」と読み違えると、動いていたものを壊す。**
func TestSendToServerWithoutSTARTTLS(t *testing.T) {
	f := &fakeSMTP{offerSTARTTLS: false}
	addr := f.start(t)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	err = Send(Config{Host: host, Port: port}, "from@example.com",
		[]string{"to@example.com"}, []byte("Subject: t\r\n\r\nbody"))
	if err != nil {
		t.Fatalf("STARTTLS を出さないサーバへ送れなかった: %v", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(f.gotFrom, "from@example.com") {
		t.Errorf("MAIL FROM が届いていない: %q", f.gotFrom)
	}
	if len(f.gotRcpt) != 1 || !strings.Contains(f.gotRcpt[0], "to@example.com") {
		t.Errorf("RCPT TO が届いていない: %v", f.gotRcpt)
	}
	if !strings.Contains(f.gotData, "body") {
		t.Errorf("本文が届いていない: %q", f.gotData)
	}
}

// STARTTLS を出しているのに失敗する場合は、既定では落とす（平文へ降格しない）。
//
// **「出していない」と「出したが失敗した」を同じ扱いにしない。** 前者は
// そのまま進み、後者は AllowPlaintextFallback 次第。
func TestSendFailsWhenAdvertisedSTARTTLSFails(t *testing.T) {
	f := &fakeSMTP{offerSTARTTLS: true} // 出すが、TLS は実際には話せない
	addr := f.start(t)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	err = Send(Config{Host: host, Port: port}, "from@example.com",
		[]string{"to@example.com"}, []byte("Subject: t\r\n\r\nbody"))
	if err == nil {
		t.Error("STARTTLS を出しておいて失敗したのに、送信が成功扱いになった")
	}
}

func TestConfigPortDefault(t *testing.T) {
	if got := (Config{}).port(); got != "587" {
		t.Errorf("既定ポートは 587 のはず: %q", got)
	}
	if got := (Config{Port: "465"}).port(); got != "465" {
		t.Errorf("指定を尊重するはず: %q", got)
	}
}

func TestSendRejectsEmptyInput(t *testing.T) {
	if err := Send(Config{}, "a@b", []string{"c@d"}, nil); err == nil {
		t.Error("ホスト未設定を弾いていない")
	}
	if err := Send(Config{Host: "h"}, "a@b", nil, nil); err == nil {
		t.Error("宛先なしを弾いていない")
	}
}
