package smtpx

import (
	"net"
	"strings"
	"testing"
)

// TestSendStripsDisplayNameFromEnvelope は 2026-09-17〜09-23 の実害を止める。
//
// 検証 EC2 の `SMTP_FROM` に `Kizashi <soc@example.com>` が
// 入っていて、日次ダイジェストが 7 日連続で配送に失敗していた:
//
//	MAIL FROM失敗: 555 5.5.2 Syntax error, cannot decode response
//
// **`Send` の呼び出し側は 10 箇所あり、うち 6 箇所が env の値をそのまま渡す。**
// 呼び出し側で直すと 6 箇所を数えて回ることになり、次に増えた 1 箇所が
// また落ちる。ここ（全経路が必ず通る唯一の MAIL FROM）で正規化する。
//
// 検査が `Send` を通すのは意図的。`mailhdr.Address` の単体検査だけだと、
// **`Send` がそれを呼ぶのをやめても緑のまま**になる。
func TestSendStripsDisplayNameFromEnvelope(t *testing.T) {
	f := &fakeSMTP{offerSTARTTLS: false}
	addr := f.start(t)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	err = Send(Config{Host: host, Port: port},
		"Kizashi <soc@example.com>",
		[]string{"SOC 担当 <soc@example.com>"},
		[]byte("Subject: t\r\n\r\nbody"))
	if err != nil {
		t.Fatalf("送信に失敗: %v", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// Gmail が拒否したのは表示名がコマンド引数に混ざったこと。
	// 「アドレスが含まれる」だけでは**表示名つきでも通ってしまう**ので、
	// 表示名が消えていることを直接見る。
	if strings.Contains(f.gotFrom, "Kizashi") {
		t.Errorf("MAIL FROM に表示名が残っている: %q", f.gotFrom)
	}
	if !strings.Contains(f.gotFrom, "<soc@example.com>") {
		t.Errorf("MAIL FROM にアドレスが無い: %q", f.gotFrom)
	}

	if len(f.gotRcpt) != 1 {
		t.Fatalf("RCPT TO の数が %d", len(f.gotRcpt))
	}
	if strings.Contains(f.gotRcpt[0], "担当") {
		t.Errorf("RCPT TO に表示名が残っている: %q", f.gotRcpt[0])
	}
	if !strings.Contains(f.gotRcpt[0], "<soc@example.com>") {
		t.Errorf("RCPT TO にアドレスが無い: %q", f.gotRcpt[0])
	}
}

// TestSendKeepsBareAddressesUnchanged は正規化が**動いているものを壊さない**こと。
//
// 逆向きの失敗を 1 度やっている（2026-09-07、STARTTLS を無条件に試みて
// 送れなくなった）。「安全側に寄せる」変更は、寄せた先で動いていた形を
// 壊していないかを必ず併せて見る。
func TestSendKeepsBareAddressesUnchanged(t *testing.T) {
	f := &fakeSMTP{offerSTARTTLS: false}
	addr := f.start(t)
	host, port, _ := net.SplitHostPort(addr)

	if err := Send(Config{Host: host, Port: port}, "from@example.com",
		[]string{"to@example.com"}, []byte("Subject: t\r\n\r\nbody")); err != nil {
		t.Fatalf("送信に失敗: %v", err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(f.gotFrom, "<from@example.com>") {
		t.Errorf("MAIL FROM = %q", f.gotFrom)
	}
	if len(f.gotRcpt) != 1 || !strings.Contains(f.gotRcpt[0], "<to@example.com>") {
		t.Errorf("RCPT TO = %v", f.gotRcpt)
	}
}
