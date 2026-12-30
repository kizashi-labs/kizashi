//go:build windows

package windows

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/netparse"
)

// tls_sniffer_windows.go — Windows JA3 capture via a raw-socket TLS-handshake sniffer.
//
// The eBPF sensor (Linux) reads the ClientHello from a kprobe and keeps the PID. Windows
// has no equivalent user-mode payload hook: ETW (Schannel/DNS-Client) attributes a PID but
// carries no raw ClientHello bytes, while a raw socket sees the bytes but not the owning
// process. JA3 needs the bytes, so this sensor sniffs TCP with a promiscuous raw socket
// (the same mechanism the DNS collector's fallback uses) and computes the fingerprint;
// process attribution is left empty (the server's C2 blocklist keys on the fingerprint +
// destination, not the PID). Opt-in and best-effort: raw sockets + SIO_RCVALL need admin.
//
// Live verification pending (raw-socket capture cannot run in CI); the IPv4/TCP/TLS parse
// it depends on is unit-tested in agent/internal/netparse.

// sioRCVALL enables promiscuous capture on a raw socket so OUTBOUND ClientHellos are seen
// (WSAIoctl control code; not exported by x/sys/windows).
const sioRCVALL = 0x98000001

// WindowsTLSSensor captures TLS ClientHellos and emits JA3 tls_handshake events.
type WindowsTLSSensor struct {
	socket windows.Handle
	cancel context.CancelFunc
}

// NewWindowsTLSSensor creates the sensor.
func NewWindowsTLSSensor() *WindowsTLSSensor { return &WindowsTLSSensor{} }

// Start opens a promiscuous raw TCP socket and streams JA3 fingerprints until ctx is
// cancelled. Signature matches the ETW remote-thread sensor / tlsSensorStarter.
func (c *WindowsTLSSensor) Start(ctx context.Context, agentID string, sender collector.EventSender) error {
	if sender == nil {
		return nil
	}
	ctx, c.cancel = context.WithCancel(ctx)

	// AF_INET=2, SOCK_RAW=3, IPPROTO_TCP=6.
	sock, err := windows.Socket(2, 3, 6)
	if err != nil {
		return fmt.Errorf("raw TCP socket: %w (管理者権限が必要です)", err)
	}
	c.socket = sock

	// ★**bind できなければ始めない。** 以前のコメントは「bind しなくても捕捉できる」
	// としていたが、Windows の recvfrom は bind していないソケットに WSAEINVAL を
	// 即座に返す。黙って先へ進むと、何も捕捉しないまま受信ループが空回りする
	// （DNS の生ソケットが実際にそうなっていた。2026-10-20）。
	if err := bindPromiscuous(sock); err != nil {
		_ = windows.Closesocket(sock)
		return fmt.Errorf("raw TCP socket を受信できる状態にできません（TLS 指紋は捕捉されません）: %w", err)
	}

	go c.readPackets(ctx, agentID, sender)
	return nil
}

func (c *WindowsTLSSensor) readPackets(ctx context.Context, agentID string, sender collector.EventSender) {
	defer windows.Closesocket(c.socket)
	buf := make([]byte, 65535)
	backoff := newRecvBackoff("tls_raw_socket")
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, _, err := windows.Recvfrom(c.socket, buf, 0)
		if err != nil {
			if ctx.Err() != nil || !backoff.failed(ctx, err) {
				return
			}
			continue
		}
		backoff.ok()
		tp, ok := netparse.ClientHelloFromIPv4TCP(buf[:n])
		if !ok {
			continue
		}
		// No PID from a raw socket; the fingerprint + destination carry the detection.
		batch := collector.ProcessTLSHandshake(agentID, tp.DstIP, tp.DstPort, "", "", 0, tp.Record, nil)
		if batch == nil {
			continue
		}
		if err := sender.SendEvents(ctx, batch); err != nil {
			if ctx.Err() != nil {
				return
			}
		}
	}
}

// Stop cancels the sensor and closes the socket.
func (c *WindowsTLSSensor) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	if c.socket != 0 {
		return windows.Closesocket(c.socket)
	}
	return nil
}

// bindPromiscuous は生ソケットを主要な IPv4 アドレスに bind し、SIO_RCVALL で
// 外向きのパケットも受け取れるようにする。bind できなければエラー（受信できない
// ソケットで受信ループを回さない）。SIO_RCVALL の失敗は Warn —— 内向きは
// 受け取れるので止めはしないが、外向きの問い合わせ・ClientHello は見えない。
func bindPromiscuous(sock windows.Handle) error {
	lip, err := primaryLocalIPv4()
	if err != nil {
		return fmt.Errorf("bind するアドレスがありません: %w", err)
	}
	if err := windows.Bind(sock, &windows.SockaddrInet4{Addr: lip}); err != nil {
		return fmt.Errorf("bind %d.%d.%d.%d: %w", lip[0], lip[1], lip[2], lip[3], err)
	}
	in := uint32(1)
	var ret uint32
	if err := windows.WSAIoctl(sock, sioRCVALL, (*byte)(unsafe.Pointer(&in)), 4, nil, 0, &ret, nil, 0); err != nil {
		slog.Warn("SIO_RCVALL を有効にできません。内向きのパケットしか見えません（外向きの DNS 問い合わせ・ClientHello は捕捉されません）",
			"error", err)
	}
	return nil
}

// primaryLocalIPv4 returns the first non-loopback IPv4 address, needed to bind before
// enabling SIO_RCVALL.
func primaryLocalIPv4() ([4]byte, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return [4]byte{}, err
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() {
			continue
		}
		if v4 := ipnet.IP.To4(); v4 != nil {
			return [4]byte{v4[0], v4[1], v4[2], v4[3]}, nil
		}
	}
	return [4]byte{}, fmt.Errorf("no non-loopback IPv4 address")
}
