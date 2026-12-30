//go:build windows

package windows

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
	"github.com/google/uuid"
	"golang.org/x/sys/windows"
)

const (
	// dnsClientGUID is the Microsoft-Windows-DNS-Client ETW provider. Event 3006
	// fires for every DNS query at the Windows resolver (DnsQuery) level, carrying
	// the QueryName/QueryType AND the querying process PID — neither of which the
	// raw-socket sniffer can attribute. It also sees queries the raw UDP/53 sniff
	// misses (the PID-level query record).
	dnsClientGUID = "{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}"
	etwDNSSession = "EDR-Agent-DNSClient"
	etwDNSQueryID = 3006 // DNS query initiated
)

// WindowsDNSCollector captures DNS queries via real-time ETW when opted in,
// otherwise via a raw socket sniffing UDP/53.
type WindowsDNSCollector struct {
	socket      windows.Handle
	cancel      context.CancelFunc
	out         chan<- collector.DNSEvent
	etwSession  *etw.RealTimeSession
	etwConsumer *etw.Consumer
	// dedupe は ETW と生ソケットを両方動かしているときだけ非 nil（dns_dedupe.go）。
	// ETW のイベント処理は Start が書いている最中にも走るので atomic で持つ。
	dedupe atomic.Pointer[dnsDedupe]
}

// dnsDedupeHold は、生ソケットで拾った問い合わせを ETW と突き合わせるまで
// 手元に置く時間。
//
// ★**ここを広げても自己ノイズは消せない。** 一度 5 秒にしたが戻した。理由は
// 下の「両立しない」。
//
// 実測 (2026-12-01、検証EC2 の 45 日・Windows 2 台): pid=0 の DNS イベントと、
// 同じ `名前|種別` の pid 有イベントの符号つき時間差（pid有 − pid=0）は
//
//	+2.001 〜 +2.284 秒   66 件   ← ETW 写しが hold をまたいで遅れて着いた
//	+0.036 〜 +0.354 秒   11 件   ← 別ラウンドの問い合わせに当たった分
//	 0.4   〜 2.0   秒      0 件   ← hold で切れるので原理上出ない（打ち切り）
//
// つまり ETW の配送は **2 秒をまたぐことがあり**（セッションは FlushTimer=1 秒
// だが、ProcessTrace の配送と flushDeduped の 500ms ティックが乗る）、超えた分は
// 畳めずに「PID の無い重複」として送られる。Windows の DNS イベントの
// **13〜16% が pid=0**（ENDPOINT-02 2469/18438、ENDPOINT-01 2844/17783、7 日）で、
// 3 日で 525 件がこのレースだった。その重複は #2093 の自己ノイズ抑止
// （cmd/agent/selfdns.go、PID が本体と一致することを条件にする）も通り抜ける。
//
// ─── 両立しない ──────────────────────────────────────────────
//
// **後側の窓は、この漏れを畳むには ETW の遅延（2.0〜2.3 秒）以上でなければ
// ならない。そしてその広さは必ず別の穴を開ける** —— 別プロセスが接続先への
// TXT を自前の UDP/53 で t=0 に送り、本体の同名・同種別の ETW が t=+3 秒に
// 届くと、raw はその ETW と突き合わされて落ちる。本体側の ETW は selfdns でも
// 送られないので、**サーバにはどちらも届かない**（Codex の指摘 2 件、PR #2166）。
//
// 名前・種別・時刻しか手がかりが無いので、「自分の問い合わせの重複」と
// 「別プロセスの自前の問い合わせ」は**原理的に見分けられない**。だから hold は
// 配送の遅延の境界（2 秒）に戻し、**自己ノイズはここでは解かない**。
// 残る漏れの扱いは PR の説明を参照（サーバ側の抑制で名前で絞るのが筋）。
const dnsDedupeHold = 2 * time.Second

// dnsDedupeSkew は、**同じ問い合わせなら ETW を見た時刻は生ソケットの時刻以降**
// という前提のもとで、前にずれることを許す幅。
//
// ETW のイベントは問い合わせが起きた後に配送されるので、順序が逆に見えるのは
// 2 つの経路（ETW のバッファ配送と raw ソケットの受信待ち）の処理のゆらぎの分
// だけで、ミリ秒の桁である。**以前はここも hold（＝前側も ±2 秒）だった**ので、
// ETW を見た後に来た別プロセスの問い合わせを、2 秒前の ETW と突き合わせて
// 落としていた。前側をここまで絞るのは、広げる前より**狭い**側の変更である。
const dnsDedupeSkew = 250 * time.Millisecond

// NewWindowsDNSCollector creates a new Windows DNS collector.
func NewWindowsDNSCollector() *WindowsDNSCollector {
	return &WindowsDNSCollector{}
}

// Start begins capturing DNS queries. Real-time ETW (Microsoft-Windows-DNS-Client)
// attributes each query to its process (PID). It is tried by DEFAULT
// (etwNetworkEnabled; opt-out via EDR_AGENT_ETW_NETWORK=0).
//
// ★**ETW が動いても生ソケットは止めない。** DNS-Client が見るのは Windows の
// 名前解決の API を通った問い合わせだけで、自分で UDP/53 を組み立てて送るもの
// （DNS トンネリングの道具）は生ソケットにしか出ない。両方に出た問い合わせは
// dnsDedupe で 1 件にまとめる（ETW の方＝送り主付きを残す）。
func (c *WindowsDNSCollector) Start(ctx context.Context, out chan<- collector.DNSEvent) error {
	etwRunning := false
	if etwNetworkEnabled() {
		if err := c.startETW(ctx, out); err != nil {
			slog.Warn("ETW DNS監視を開始できませんでした。rawソケットだけで続けます", "error", err)
		} else {
			// 始めた直後の数件は突き合わせの記憶に載らない（重複が送られるだけ）。
			c.dedupe.Store(newDNSDedupe(dnsDedupeHold))
			slog.Info("ETW DNS監視を開始しました (Microsoft-Windows-DNS-Client)。rawソケットも併用します")
			etwRunning = true
		}
	}

	// AF_INET=2, SOCK_RAW=3, IPPROTO_UDP=17
	sock, err := windows.Socket(2, 3, 17)
	if err != nil {
		if etwRunning {
			// ETW は動いているので DNS 全体は止めない。自前の UDP/53 だけが見えない。
			c.dedupe.Store(nil)
			slog.Warn("rawソケットを開けません。ETW（名前解決の API 経由）だけで続けます", "error", err)
			return nil
		}
		// Raw sockets may require elevated privileges
		return fmt.Errorf("raw socket: %w (管理者権限が必要です)", err)
	}
	// ★**bind してから SIO_RCVALL。** 以前は bind しないまま受信していた。
	// Windows の recvfrom は bind していないソケットに WSAEINVAL を即座に返すので、
	// 1 件も捕捉できないまま 1 コアを使い切って空回りしていた（WIN-ENDPOINT-02、
	// 2026-10-20。DNS イベントは 7 日で 0 件）。問い合わせは外向きなので
	// SIO_RCVALL も要る（TLS センサーと同じ手順）。
	if err := bindPromiscuous(sock); err != nil {
		_ = windows.Closesocket(sock)
		if etwRunning {
			c.dedupe.Store(nil)
			slog.Warn("rawソケットを受信できる状態にできません。ETW（名前解決の API 経由）だけで続けます", "error", err)
			return nil
		}
		return fmt.Errorf("raw socket を受信できる状態にできません（DNS は捕捉されません。ETW 経路も使えませんでした）: %w", err)
	}
	c.socket = sock

	go c.readPackets(ctx, out)
	if d := c.dedupe.Load(); d != nil {
		go c.flushDeduped(ctx, d, out)
	}
	return nil
}

// flushDeduped は、手元に置いた生ソケットの問い合わせのうち ETW で見なかった
// ものを送ります。
func (c *WindowsDNSCollector) flushDeduped(ctx context.Context, d *dnsDedupe, out chan<- collector.DNSEvent) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			for _, evt := range d.due(now) {
				select {
				case out <- evt:
				default:
				}
			}
		}
	}
}

// startETW opens a real-time ETW session on the DNS-Client provider and streams
// DNS query events. Any failure is returned so the caller can fall back.
func (c *WindowsDNSCollector) startETW(ctx context.Context, out chan<- collector.DNSEvent) error {
	ctx, c.cancel = context.WithCancel(ctx)
	c.out = out
	cons, err := c.establishETW(ctx)
	if err != nil {
		return err
	}
	goSuperviseETWSession(ctx, etwDNSSession, cons, c.establishETW, c.teardownETW)
	// 届いた件数を見張る（etw_liveness.go の etwLivenessWatched）。
	registerETWLiveness(ctx, etwDNSSession, sensorETWDNS, etwSilentDNS, dnsETWDelivered.Load)
	return nil
}

func (c *WindowsDNSCollector) establishETW(ctx context.Context) (*etw.Consumer, error) {
	prov, err := etw.ParseProvider(dnsClientGUID)
	if err != nil {
		return nil, fmt.Errorf("resolve dns-client provider: %w", err)
	}
	prov.EnableLevel = 0xFF // TRACE_LEVEL_VERBOSE

	session := etw.NewRealTimeSession(etwDNSSession)
	if err := session.EnableProvider(prov); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("enable provider: %w", err)
	}

	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	consumer.EventCallback = func(e *etw.Event) error {
		dnsETWDelivered.Add(1) // 捨てる前に数える
		c.handleETWEvent(e, c.out)
		return nil
	}
	if err := consumer.Start(); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("start consumer: %w", err)
	}

	c.etwSession = session
	c.etwConsumer = consumer
	return consumer, nil
}

func (c *WindowsDNSCollector) teardownETW() {
	consumer, session := c.etwConsumer, c.etwSession
	c.etwSession, c.etwConsumer = nil, nil
	if consumer != nil {
		_ = consumer.Stop()
	}
	if session != nil {
		_ = session.Stop()
	}
}

// handleETWEvent converts a DNS-Client query event into a DNSEvent, attributing
// it to the querying process. It stays lightweight so the ETW callback never
// blocks the trace.
func (c *WindowsDNSCollector) handleETWEvent(e *etw.Event, out chan<- collector.DNSEvent) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("ETW DNSイベント処理でパニックを回復しました", "panic", r)
		}
	}()

	if e.System.EventID != etwDNSQueryID {
		return
	}
	name, _ := e.GetPropertyString("QueryName")
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return
	}

	qtype := "A"
	if qt, ok := e.GetPropertyString("QueryType"); ok && qt != "" {
		if n, err := strconv.ParseUint(qt, 0, 16); err == nil {
			qtype = windowsDNSQTypeString(uint16(n))
		} else {
			qtype = qt
		}
	}

	evt := collector.DNSEvent{
		ID:        uuid.New().String(),
		Timestamp: time.Now(),
		Query:     name,
		QueryType: qtype,
		PID:       e.System.Execution.ProcessID,
	}
	fillDNSOwner(&evt, pidToName(evt.PID), usernameForPID)
	if d := c.dedupe.Load(); d != nil {
		d.sawETW(evt, evt.Timestamp)
	}
	select {
	case out <- evt:
	default:
	}
}

func (c *WindowsDNSCollector) readPackets(ctx context.Context, out chan<- collector.DNSEvent) {
	defer windows.Closesocket(c.socket)

	buf := make([]byte, 65535)
	backoff := newRecvBackoff("dns_raw_socket")

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, _, err := windows.Recvfrom(c.socket, buf, 0)
		if err != nil {
			if !backoff.failed(ctx, err) {
				return
			}
			continue
		}
		backoff.ok()

		evt, ok := parseWindowsDNSPacket(buf[:n])
		if !ok {
			continue
		}
		if d := c.dedupe.Load(); d != nil {
			// ETW と突き合わせてから送る（flushDeduped）。
			d.holdRaw(evt, time.Now())
			continue
		}

		select {
		case out <- evt:
		case <-ctx.Done():
			return
		default:
		}
	}
}

// Stop cancels the collector's context — the ETW supervisor observes this to tear
// down its session/consumer — and closes the raw socket if the sniffer is active.
func (c *WindowsDNSCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	if c.socket != 0 {
		return windows.Closesocket(c.socket)
	}
	return nil
}

// parseWindowsDNSPacket parses a raw IP packet (Windows raw socket includes IP header).
func parseWindowsDNSPacket(pkt []byte) (collector.DNSEvent, bool) {
	if len(pkt) < 28 {
		return collector.DNSEvent{}, false
	}

	// IP header
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return collector.DNSEvent{}, false
	}

	// Must be UDP
	if pkt[9] != 17 {
		return collector.DNSEvent{}, false
	}

	// UDP: dst port
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	if dstPort != 53 {
		return collector.DNSEvent{}, false
	}

	dnsStart := ihl + 8
	if len(pkt) < dnsStart+12 {
		return collector.DNSEvent{}, false
	}
	dns := pkt[dnsStart:]

	// QR bit: 0 = query
	flags := binary.BigEndian.Uint16(dns[2:4])
	if flags&0x8000 != 0 {
		return collector.DNSEvent{}, false
	}

	qdcount := binary.BigEndian.Uint16(dns[4:6])
	if qdcount == 0 {
		return collector.DNSEvent{}, false
	}

	domain, qtype, ok := parseWindowsDNSQuestion(dns[12:])
	if !ok || domain == "" {
		return collector.DNSEvent{}, false
	}

	return collector.DNSEvent{
		ID:        uuid.New().String(),
		Timestamp: time.Now(),
		Query:     domain,
		QueryType: qtype,
	}, true
}

func parseWindowsDNSQuestion(data []byte) (domain, qtype string, ok bool) {
	var labels []string
	offset := 0

	for offset < len(data) {
		length := int(data[offset])
		if length == 0 {
			offset++
			break
		}
		if length&0xC0 == 0xC0 {
			offset += 2
			break
		}
		if offset+1+length > len(data) {
			return "", "", false
		}
		labels = append(labels, string(data[offset+1:offset+1+length]))
		offset += 1 + length
	}

	domain = strings.Join(labels, ".")

	if offset+4 > len(data) {
		return domain, "A", true
	}

	qtypeVal := binary.BigEndian.Uint16(data[offset : offset+2])
	return domain, windowsDNSQTypeString(qtypeVal), true
}

func windowsDNSQTypeString(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

// fillDNSOwner は ETW で拾った問い合わせに送り主（プロセス名・利用者）を付けます。
// image は pidToName の結果（引けなければ空）。ネットワーク収集の
// fillPolledOwner と同じく、ProcessName には**実体の名前（basename）**を入れます。
//
// ★以前は PID と利用者だけを埋め、ProcessName を一度も埋めていませんでした。
// 実測 (2026-11-10、1 時間): 1.4.41 の WIN-ENDPOINT-01 は DNS 106 件のうち
// PID 90 件・利用者 79 件が付いていたのに、**プロセス名は 0 件**。サーバの
// DNS セキュリティ画面と脅威ハンティング（dns の process_name）は、どの
// プロセスが引いたかを PID でしか示せませんでした。
func fillDNSOwner(evt *collector.DNSEvent, image string, user func(uint32) (string, error)) {
	// PID 0 は送り主が分からない。pidToName は "System Idle Process" を返すが、
	// それを名乗らせると誤った持ち主になる。
	if evt.PID == 0 {
		return
	}
	if image != "" {
		evt.ProcessName = filepath_base(image)
	}
	// 利用者名。Linux の DNS は AF_PACKET でプロセスが見えないため常に空だが、
	// Windows は ETW が PID を持つので解決できる。引けなければ空 = 「不明」。
	if name, err := user(evt.PID); err == nil {
		evt.Username = name
	}
}

// dnsETWDelivered はこのセッションに届いた ETW イベントの累計（絞り込みの前）。
var dnsETWDelivered atomic.Uint64
