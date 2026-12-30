//go:build windows

package windows

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// TestLiveTCPCloseCarriesBytes は、実際の ETW で、中身の分かる接続の終わりに
// 正しい通信量と長さが載ることを確かめる。ETW のセッションに管理者権限が要る。
//
// 稼働中の agent と同じ名前のセッションを開くので、agent の居る端末では流さない。
// CI では必ず走らせる（飛ばすと緑と見分けがつかない）。手元は EDR_LIVE_ETW=1。
func TestLiveTCPCloseCarriesBytes(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" && os.Getenv("EDR_LIVE_ETW") != "1" {
		t.Skip("実際の ETW を使う試験。手元では EDR_LIVE_ETW=1 と管理者権限が要る")
	}
	host := nonLoopbackIPv4(t) // ループバックの接続は collector が捨てる

	c, out := NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 4096)
	if err := c.startETW(context.Background(), out); err != nil {
		t.Fatalf("ETW セッションを開けません: %v", err)
	}
	defer func() { _ = c.Stop() }()
	time.Sleep(time.Second)

	const up, down, hold = 200000, 2500, 500 * time.Millisecond
	ln, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		s, err := ln.Accept()
		if err != nil {
			return
		}
		defer s.Close()
		_, _ = io.CopyN(io.Discard, s, up)
		time.Sleep(hold)
		_, _ = s.Write(make([]byte, down))
	}()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
	if _, err := conn.Write(make([]byte, up)); err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, conn); err != nil || n != down {
		t.Fatalf("受信 %d, %v", n, err)
	}
	conn.Close()

	starts := 0
	deadline := time.After(15 * time.Second)
	for {
		select {
		case evt := <-out:
			// 受けた側（inbound）も同じ端点で 1 件出る。ここで見るのは外向きだけ。
			if evt.Protocol != "tcp" || evt.SrcPort != port || evt.Direction != "outbound" {
				continue
			}
			if !evt.Closed {
				starts++
				if evt.BytesSent != 0 || evt.BytesRecv != 0 {
					t.Errorf("始まりに通信量が載っています: %+v", evt)
				}
				continue
			}
			t.Logf("close: sent=%d recv=%d dur=%v pid=%d", evt.BytesSent, evt.BytesRecv, evt.Duration, evt.PID)
			if starts != 1 || evt.BytesSent != up || evt.BytesRecv != down || evt.PID != uint32(os.Getpid()) {
				t.Errorf("始まり %d 件、終わり %+v, want 1 件 sent=%d recv=%d", starts, evt, up, down)
			}
			if evt.Duration < hold || evt.Duration > hold+5*time.Second {
				t.Errorf("Duration = %v, want %v 以上", evt.Duration, hold)
			}
			return
		case <-deadline:
			t.Fatalf("終わりが届きません（始まり %d 件）", starts)
		}
	}
}

// TestLiveTCPAcceptIsReportedPeerToSelf は、実際の ETW で、受けた接続が 1 件だけ、
// 相手 → 自分の向きで届くことを確かめる。イベント番号と saddr の向きは manifest の
// 文面からは読み違えやすく（IPv4 は 17 を accept と思い込んでいた）、合成イベントの
// 試験では思い込みごと通ってしまう。
func TestLiveTCPAcceptIsReportedPeerToSelf(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" && os.Getenv("EDR_LIVE_ETW") != "1" {
		t.Skip("実際の ETW を使う試験。手元では EDR_LIVE_ETW=1 と管理者権限が要る")
	}
	hosts := map[string]string{"tcp4": nonLoopbackIPv4(t)}
	if h := nonLoopbackIPv6(t); h != "" {
		hosts["tcp6"] = h
	} else {
		t.Log("ループバック以外の IPv6 が無いので、IPv4 だけを確かめます")
	}

	c, out := NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 4096)
	if err := c.startETW(context.Background(), out); err != nil {
		t.Fatalf("ETW セッションを開けません: %v", err)
	}
	defer func() { _ = c.Stop() }()
	time.Sleep(time.Second)

	for network, host := range hosts {
		t.Run(network, func(t *testing.T) {
			ln, err := net.Listen(network, net.JoinHostPort(host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			conn, err := net.Dial(network, ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			s, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			client := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
			listen := uint16(ln.Addr().(*net.TCPAddr).Port)
			_, _ = conn.Write([]byte("x"))
			_, _ = s.Read(make([]byte, 1))
			conn.Close()
			s.Close()

			// 切断まで届いた後の 1 秒で、余分な 1 件が来ないことも見る。
			inbound, closed := 0, false
			deadline := time.After(15 * time.Second)
			for {
				select {
				case evt := <-out:
					mine := evt.SrcPort == client && evt.DstPort == listen ||
						evt.SrcPort == listen && evt.DstPort == client
					if evt.Protocol != "tcp" || !mine {
						continue
					}
					if evt.Closed {
						if evt.Direction != "outbound" {
							t.Errorf("受けた側の終わりを出しました: %+v", evt)
						}
						closed = true
						deadline = time.After(time.Second)
						continue
					}
					if evt.Direction != "inbound" {
						continue
					}
					inbound++
					t.Logf("accept: %s:%d -> %s:%d pid=%d", evt.SrcIP, evt.SrcPort, evt.DstIP, evt.DstPort, evt.PID)
					if evt.SrcPort != client || evt.DstPort != listen || evt.SrcIP != host || evt.DstIP != host ||
						evt.PID != uint32(os.Getpid()) {
						t.Errorf("受信 = %+v, want 相手 :%d → 自分 :%d", evt, client, listen)
					}
				case <-deadline:
					if inbound != 1 || !closed {
						t.Errorf("受信 %d 件（want 1）、終わり %v", inbound, closed)
					}
					return
				}
			}
		})
	}
}

// nonLoopbackIPv6 はゾーンの要らない IPv6 アドレスを返す。無ければ空。
func nonLoopbackIPv6(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() == nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String()
		}
	}
	return ""
}

func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String()
		}
	}
	t.Fatal("ループバック以外の IPv4 がありません")
	return ""
}
