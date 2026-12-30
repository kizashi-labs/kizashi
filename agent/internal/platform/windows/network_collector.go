//go:build windows

package windows

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/edr-platform/agent/internal/collector"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
	"github.com/google/uuid"
	"golang.org/x/sys/windows"
)

const (
	// kernelNetworkGUID is the Microsoft-Windows-Kernel-Network ETW provider.
	// It emits a real-time event for every TCP connect/accept (and more), which
	// closes the gap left by the 500ms TCP-table polling — short-lived
	// connections (e.g. sub-second C2 beacons) are no longer missed.
	kernelNetworkGUID = "{7dd42a49-5329-4832-8dfd-43d979153a88}"
	etwNetSessionName = "EDR-Agent-KernelNetwork"
	etwTCPConnectV4ID = 12 // KERNEL_NETWORK_TASK_TCP connect, IPv4 (outbound)
	etwTCPConnectV6ID = 28 // connect, IPv6
	// accept, IPv4 (inbound)。**17 ではない** —— 17 は「接続の失敗」（項目は Proto /
	// FailureCode だけ）で、17 を見ていた間は IPv4 の受信が 1 件も出ていなかった。
	etwTCPAcceptV4ID = 15
	etwTCPAcceptV6ID = 31 // accept, IPv6

	// 接続ごとの送受信量と切断（tcp_flow.go）。TCPCOPY (18 / 34) は受信と同じ
	// データをもう一度数えるので使わない。
	etwTCPSendV4ID       = 10
	etwTCPRecvV4ID       = 11
	etwTCPDisconnectV4ID = 13
	etwTCPSendV6ID       = 26
	etwTCPRecvV6ID       = 27
	etwTCPDisconnectV6ID = 29

	// UDP。**キーワードは IPv4 / IPv6 の 2 つだけで TCP と UDP を分ける鍵が
	// 無い**ので、これらは購読を変えなくても既に配送されていた —— ハンドラが
	// EventID で捨てていただけである（実機の manifest で確認、負債 P4-13）。
	//
	//	wevtutil gp Microsoft-Windows-Kernel-Network /ge /gm:true /f:xml
	//	  EventID=42 UDPv4: %2 bytes transmitted from %4:%6 to %3:%5.
	//	  EventID=43 UDPv4: %2 bytes received    from %4:%6 to %3:%5.
	//	  EventID=58 UDPv6: 送信 / EventID=59 UDPv6: 受信
	etwUDPSendV4ID = 42
	etwUDPRecvV4ID = 43
	etwUDPSendV6ID = 58
	etwUDPRecvV6ID = 59
)

// Windows IP Helper API constants
//
// **ポーリング経路は TCP だけです。UDP は ETW で拾います**（P4-13）。
//
// GetExtendedUdpTable を足せば UDP も列挙できそうに見えますが、**あの API は
// リモート端点を一切返しません**（返すのはローカル束縛と PID だけ）。一方
// Linux が出しているのは `/proc/net/udp` の `state == 01`（connect 済み）の行で、
// これには相手がいます。**ポーリングでは同じ意味のイベントを作れない**ので、
// 両端点を持つ ETW の UdpIp イベントを畳んで使います（udp_flow.go）。
var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modiphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	tcpTableOwnerPIDConnections = 4
	afInet                      = 2
)

// MIB_TCPROW_OWNER_PID matches the Windows structure
type tcpRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// tcpTableOwnerPIDStruct wraps a slice of tcpRowOwnerPID
type tcpTableOwnerPIDStruct struct {
	NumEntries uint32
	Table      [1]tcpRowOwnerPID
}

// WindowsNetworkCollector observes TCP connections, via real-time ETW when
// opted in, otherwise by polling the IP Helper API TCP table.
type WindowsNetworkCollector struct {
	cancel      context.CancelFunc
	out         chan<- collector.NetworkEvent
	etwSession  *etw.RealTimeSession
	etwConsumer *etw.Consumer
	flows       *tcpFlowTable
}

// NewWindowsNetworkCollector creates a new Windows network collector.
func NewWindowsNetworkCollector() *WindowsNetworkCollector {
	return &WindowsNetworkCollector{flows: newTCPFlowTable(tcpFlowMax)}
}

// Start begins observing network connections. Real-time ETW
// (Microsoft-Windows-Kernel-Network) captures every TCP connect/accept with no
// polling gaps. It is tried by DEFAULT (etwNetworkEnabled; opt-out via
// EDR_AGENT_ETW_NETWORK=0) and the TCP-table polling remains the automatic
// fallback on any failure (non-admin, session error).
func (c *WindowsNetworkCollector) Start(ctx context.Context, out chan<- collector.NetworkEvent) error {
	if etwNetworkEnabled() {
		if err := c.startETW(ctx, out); err != nil {
			slog.Warn("ETWネットワーク監視を開始できませんでした。ポーリングにフォールバックします", "error", err)
		} else {
			slog.Info("ETWネットワーク監視を開始しました (Microsoft-Windows-Kernel-Network)")
			return nil
		}
	}
	go c.poll(ctx, out)
	return nil
}

// startETW opens a real-time ETW session on the Kernel-Network provider and
// streams TCP connect/accept events. Any failure is returned so the caller can
// fall back to polling.
func (c *WindowsNetworkCollector) startETW(ctx context.Context, out chan<- collector.NetworkEvent) error {
	ctx, c.cancel = context.WithCancel(ctx)
	c.out = out
	cons, err := c.establishETW(ctx)
	if err != nil {
		return err
	}
	goSuperviseETWSession(ctx, etwNetSessionName, cons, c.establishETW, c.teardownETW)
	// 届いた件数を見張る（etw_liveness.go の etwLivenessWatched）。
	registerETWLiveness(ctx, etwNetSessionName, sensorETWNetwork, etwSilentAlwaysFlowing, networkETWDelivered.Load)
	return nil
}

func (c *WindowsNetworkCollector) establishETW(ctx context.Context) (*etw.Consumer, error) {
	prov, err := etw.ParseProvider(kernelNetworkGUID)
	if err != nil {
		return nil, fmt.Errorf("resolve kernel-network provider: %w", err)
	}
	prov.EnableLevel = 0xFF // TRACE_LEVEL_VERBOSE

	session := etw.NewRealTimeSession(etwNetSessionName)
	if err := session.EnableProvider(prov); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("enable provider: %w", err)
	}

	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	consumer.EventCallback = func(e *etw.Event) error {
		networkETWDelivered.Add(1) // 捨てる前に数える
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

func (c *WindowsNetworkCollector) teardownETW() {
	consumer, session := c.etwConsumer, c.etwSession
	c.etwSession, c.etwConsumer = nil, nil
	if consumer != nil {
		_ = consumer.Stop()
	}
	if session != nil {
		_ = session.Stop()
	}
}

// handleETWEvent converts a Kernel-Network TCP connect/accept event into a
// NetworkEvent, and the disconnect of a connection it reported into a second,
// Closed one carrying the byte totals (tcp_flow.go). It stays lightweight (no OpenProcess / name resolution) so the
// ETW trace callback never blocks and drops buffers; PID is carried and process
// name resolution is left to consumers.
func (c *WindowsNetworkCollector) handleETWEvent(e *etw.Event, out chan<- collector.NetworkEvent) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("ETWネットワークイベント処理でパニックを回復しました", "panic", r)
		}
	}()

	var direction, proto string
	switch e.System.EventID {
	case etwTCPSendV4ID, etwTCPSendV6ID:
		c.flows.add(etwTCPFlowKey(e), etwSize(e), 0)
		return
	case etwTCPRecvV4ID, etwTCPRecvV6ID:
		c.flows.add(etwTCPFlowKey(e), 0, etwSize(e))
		return
	case etwTCPDisconnectV4ID, etwTCPDisconnectV6ID:
		if f, ok := c.flows.close(etwTCPFlowKey(e)); ok {
			evt := f.closeEvent(e.System.TimeCreated.SystemTime)
			evt.ID, evt.Timestamp = uuid.New().String(), time.Now()
			offerETWNetEvent(out, evt)
		}
		return
	case etwTCPConnectV4ID, etwTCPConnectV6ID:
		direction, proto = "outbound", "tcp"
	case etwTCPAcceptV4ID, etwTCPAcceptV6ID:
		direction, proto = "inbound", "tcp"
	case etwUDPSendV4ID, etwUDPSendV6ID:
		direction, proto = "outbound", "udp"
	case etwUDPRecvV4ID, etwUDPRecvV6ID:
		direction, proto = "inbound", "udp"
	default:
		return
	}

	// Manifest fields: for TCP saddr/sport is always the local side and daddr/dport
	// the peer; for UDP they are the datagram's own source and destination.
	dstIP, _ := e.GetPropertyString("daddr")
	if dstIP == "" {
		return
	}
	if dstIP == "127.0.0.1" || dstIP == "::1" {
		return
	}
	srcIP, _ := e.GetPropertyString("saddr")
	srcPort, dstPort := etwPort(e, "sport"), etwPort(e, "dport")

	// accept の saddr / sport は「繋いできた側」ではなく自分の側。イベントは
	// 相手 → 自分（dst_port = 待ち受けているポート）で送る。UDP の受信は最初から
	// この向きで届くので触らない。
	//
	// 入れ替えないと、src_ip でまとめるサーバの規則が逆に読む: RDP の総当たりは
	// dst_port=3389 に当たらず、ポートスキャンは自分発・相手の一時ポート宛てに
	// 見えて、10 秒に 15 接続を受けるだけのサーバで鳴る。
	if proto == "tcp" && direction == "inbound" {
		srcIP, dstIP = dstIP, srcIP
		srcPort, dstPort = dstPort, srcPort
	}

	// UDP は send / recv しか無いので、そのまま流すとデータグラム 1 個ごとに
	// 1 件になる。同じ端点どうしの往来をフローに畳んで、TCP の「接続 1 回 =
	// 1 件」と粒度を揃える（udp_flow.go / 負債 P4-13）。
	if proto == "udp" && !shouldEmitUDPFlow(srcIP, srcPort, dstIP, dstPort, time.Now()) {
		return
	}

	evt := collector.NetworkEvent{
		ID:        uuid.New().String(),
		Timestamp: time.Now(),
		SrcIP:     srcIP,
		SrcPort:   srcPort,
		DstIP:     dstIP,
		DstPort:   dstPort,
		Protocol:  proto,
		Direction: direction,
		PID:       etwPID(e, "PID"),
	}
	// 利用者名。空のまま送るとサーバの UEBA が入口で捨てる。
	// 引けないとき (権限不足・プロセス終了済み) は埋めない = 「不明」。
	if name, err := usernameForPID(evt.PID); err == nil {
		evt.Username = name
	}
	sent := offerETWNetEvent(out, evt)
	if proto != "tcp" || direction != "outbound" {
		return
	}
	// 始まりを送れた外向きの接続だけ、通信量を数え始める。始まりには通信量を
	// 載せない（サーバの持ち出し検知は両方を足すので、二重になる）。
	key := tcpFlowKey{src: srcIP, dst: dstIP, sport: srcPort, dport: dstPort}
	if !sent {
		// 切断を取りこぼした前の接続が同じ 5 組で残っていると、この接続の量が
		// 前の接続に足され、前の持ち主と長さで報告される。消しておく。
		c.flows.close(key)
		return
	}
	c.flows.open(tcpFlow{
		key:      key,
		start:    e.System.TimeCreated.SystemTime,
		pid:      evt.PID,
		username: evt.Username,
	})
}

// offerETWNetEvent hands evt to the sender and reports whether it was accepted.
//
// Unlike the polling path this must not block: this runs on the ETW trace
// callback, and stalling it makes the kernel drop whole trace buffers —
// losing far more than the single event we would be saving. The drop is
// counted instead so the loss is visible rather than silent.
func offerETWNetEvent(out chan<- collector.NetworkEvent, evt collector.NetworkEvent) bool {
	select {
	case out <- evt:
		return true
	default:
		recordNetDrop("etw")
		return false
	}
}

// etwTCPFlowKey は TCP イベントの 5 組。saddr は送信でも受信でも自分の側。
func etwTCPFlowKey(e *etw.Event) tcpFlowKey {
	src, _ := e.GetPropertyString("saddr")
	dst, _ := e.GetPropertyString("daddr")
	return tcpFlowKey{src: src, dst: dst, sport: etwPort(e, "sport"), dport: etwPort(e, "dport")}
}

// etwSize は送受信イベントのバイト数。
func etwSize(e *etw.Event) uint64 {
	if s, ok := e.GetPropertyString("size"); ok {
		if n, err := strconv.ParseUint(s, 0, 32); err == nil {
			return n
		}
	}
	return 0
}

// netEventsDropped counts network events discarded because the downstream
// sender was full. Exposed as a counter, and logged at a decreasing rate, so a
// sustained overflow is measurable rather than an invisible hole in coverage.
var netEventsDropped atomic.Uint64

// recordNetDrop increments the drop counter and logs the first drop and every
// 1000th afterwards, so a persistent backlog is visible without flooding.
func recordNetDrop(source string) {
	n := netEventsDropped.Add(1)
	if n == 1 || n%1000 == 0 {
		slog.Warn("ネットワークイベントを破棄しました（送信キューが満杯）",
			"source", source, "dropped_total", n)
	}
}

// sendNetEvent delivers a network event with backpressure instead of silently
// dropping it. The previous non-blocking `select { case out <- conn: default: }`
// discarded events whenever the downstream sender was momentarily behind. That
// loss was unmetered and total under sustained load: on a Windows host where
// file events made up ~89% of the stream, network telemetry went from ~5.3
// events/min to exactly zero for 1h45m while every other event type kept
// flowing. Blocking here matches sendProcEvent on the Linux side and yields to
// ctx cancellation so shutdown is never blocked. Returns false when ctx is
// done, signalling the caller to stop.
func sendNetEvent(ctx context.Context, out chan<- collector.NetworkEvent, evt collector.NetworkEvent) bool {
	select {
	case out <- evt:
		return true
	case <-ctx.Done():
		return false
	}
}

// etwPort parses a uint16 port from an ETW event property.
func etwPort(e *etw.Event, key string) uint16 {
	if s, ok := e.GetPropertyString(key); ok {
		if n, err := strconv.ParseUint(s, 0, 16); err == nil {
			return uint16(n)
		}
	}
	return 0
}

// etwPID parses a uint32 PID from an ETW event property.
func etwPID(e *etw.Event, key string) uint32 {
	if s, ok := e.GetPropertyString(key); ok {
		if n, err := strconv.ParseUint(s, 0, 32); err == nil {
			return uint32(n)
		}
	}
	return 0
}

func (c *WindowsNetworkCollector) poll(ctx context.Context, out chan<- collector.NetworkEvent) {
	known := make(map[string]bool)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			conns := c.getTCPConnections()
			current := make(map[string]bool)

			for _, conn := range conns {
				key := fmt.Sprintf("%s:%d->%s:%d", conn.SrcIP, conn.SrcPort, conn.DstIP, conn.DstPort)
				current[key] = true

				if !known[key] {
					if !sendNetEvent(ctx, out, conn) {
						return
					}
				}
			}
			known = current
		}
	}
}

// getTCPConnections uses GetExtendedTcpTable to enumerate TCP connections.
func (c *WindowsNetworkCollector) getTCPConnections() []collector.NetworkEvent {
	var size uint32 = 0
	// First call to get required buffer size
	procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableOwnerPIDConnections,
		0,
	)

	if size == 0 {
		return nil
	}

	buf := make([]byte, size)
	ret, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableOwnerPIDConnections,
		0,
	)
	if ret != 0 {
		return nil
	}

	table := (*tcpTableOwnerPIDStruct)(unsafe.Pointer(&buf[0]))
	numEntries := int(table.NumEntries)

	rowSize := unsafe.Sizeof(tcpRowOwnerPID{})
	var events []collector.NetworkEvent

	for i := 0; i < numEntries; i++ {
		row := (*tcpRowOwnerPID)(unsafe.Add(unsafe.Pointer(&table.Table[0]), uintptr(i)*rowSize))

		// Only ESTABLISHED connections (state = 5)
		if row.State != 5 {
			continue
		}

		srcIP := int32ToIP(row.LocalAddr)
		dstIP := int32ToIP(row.RemoteAddr)

		// Skip loopback
		if srcIP == "127.0.0.1" || dstIP == "127.0.0.1" {
			continue
		}
		// Skip unconnected
		if dstIP == "0.0.0.0" {
			continue
		}

		srcPort := uint16(ntohs(uint16(row.LocalPort)))
		dstPort := uint16(ntohs(uint16(row.RemotePort)))

		evt := collector.NetworkEvent{
			ID:        uuid.New().String(),
			Timestamp: time.Now(),
			SrcIP:     srcIP,
			SrcPort:   srcPort,
			DstIP:     dstIP,
			DstPort:   dstPort,
			Protocol:  "tcp",
			Direction: "outbound",
			PID:       row.OwningPID,
		}

		fillPolledOwner(&evt, pidToName(row.OwningPID), usernameForPID)

		events = append(events, evt)
	}

	return events
}

// fillPolledOwner は、ポーリング経路の接続に持ち主（実体のパス・名前・利用者）を
// **ETW 経路と同じ形で**付けます。image は pidToName の結果（引けなければ空）。
//
// ★ETW を有効にしていない端末（既定。EDR_AGENT_ETW は opt-in）はこの経路だけを
// 通ります。以前は ProcessName にフルパスを入れ、利用者名を引いていませんでした。
// 実測 (2026-11-09、6 時間): ETW 経路の WIN-ENDPOINT-01 は network の利用者名が
// 91.9%、ポーリング経路の WIN-ENDPOINT-02 は **0.0%**。サーバの UEBA は利用者名の
// 無いイベントを入口で捨てるので（usernameForPID）、ENDPOINT-02 の通信は UEBA に
// 1 件も届いていませんでした。名前にパスが入っていると、process_name で
// 書いた除外・規則（`svchost.exe` など）も ETW 経路の端末とだけ噛み合います。
func fillPolledOwner(evt *collector.NetworkEvent, image string, user func(uint32) (string, error)) {
	if image != "" {
		// pidToName は PID 0 に "System Idle Process" を返す。パスではないので
		// ImagePath には入れない（EnrichNetwork も ImagePath を正として扱う）。
		if strings.ContainsAny(image, `\/`) {
			evt.ImagePath = image
		}
		evt.ProcessName = filepath_base(image)
	}
	// 引けないとき（権限不足・終了済み・PID 0）は埋めない = 「不明」。
	if name, err := user(evt.PID); err == nil {
		evt.Username = name
	}
}

// Stop cancels the collector's context, which the ETW supervisor observes to tear
// down its session/consumer; polling mode also stops via the cancelled context.
func (c *WindowsNetworkCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

// ─── Helpers ──────────────────────────────────────────────────

func int32ToIP(n uint32) string {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, n)
	return net.IP(b).String()
}

func ntohs(n uint16) uint16 {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, n)
	return binary.LittleEndian.Uint16(b)
}

func pidToName(pid uint32) string {
	if pid == 0 {
		return "System Idle Process"
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)

	var buf [syscall.MAX_PATH]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

// networkETWDelivered はこのセッションに届いた ETW イベントの累計（絞り込みの前）。
var networkETWDelivered atomic.Uint64
