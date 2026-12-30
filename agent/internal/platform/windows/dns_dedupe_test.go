//go:build windows

package windows

import (
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

func q(name, qtype string) collector.DNSEvent {
	return collector.DNSEvent{Query: name, QueryType: qtype}
}

// 名前解決の API を通った問い合わせは ETW と生ソケットの両方に出る。ETW の方を
// 残し、生ソケットの方は捨てる（生ソケットが先に届いても）。
func TestDNSDedupeDropsRawWhenETWSawIt(t *testing.T) {
	d := newDNSDedupe(2 * time.Second)
	t0 := time.Unix(1000, 0)
	d.holdRaw(q("example.com", "A"), t0)                           // 生ソケットが先
	d.sawETW(q("Example.com.", "A"), t0.Add(800*time.Millisecond)) // ETW は 0.8 秒遅れ
	if got := d.due(t0.Add(3 * time.Second)); len(got) != 0 {
		t.Errorf("ETW で見た問い合わせを生ソケットからも送りました: %+v", got)
	}
}

// 自前で UDP/53 を組み立てるもの（トンネリング）は ETW に出ない。生ソケットの
// 分をそのまま送ること（これが両方を動かす理由）。
func TestDNSDedupeKeepsRawThatETWNeverSaw(t *testing.T) {
	d := newDNSDedupe(2 * time.Second)
	t0 := time.Unix(1000, 0)
	d.sawETW(q("example.com", "A"), t0)
	d.holdRaw(q("aGVsbG8.tunnel.evil.example", "TXT"), t0)
	if got := d.due(t0.Add(time.Second)); len(got) != 0 {
		t.Errorf("hold の前に送りました: %+v", got)
	}
	got := d.due(t0.Add(3 * time.Second))
	if len(got) != 1 || got[0].Query != "aGVsbG8.tunnel.evil.example" {
		t.Errorf("ETW に出ない問い合わせを落としました: %+v", got)
	}
}

// 種別が違えば別の問い合わせ。ずっと前の ETW とは突き合わせない。
func TestDNSDedupeMatchesOnTypeAndTime(t *testing.T) {
	d := newDNSDedupe(2 * time.Second)
	t0 := time.Unix(1000, 0)
	d.sawETW(q("example.com", "A"), t0)
	d.holdRaw(q("example.com", "AAAA"), t0)
	d.holdRaw(q("example.com", "A"), t0.Add(30*time.Second)) // 30 秒後の別の問い合わせ
	got := d.due(t0.Add(40 * time.Second))
	if len(got) != 2 {
		t.Errorf("種別違い・時刻違いを同じ問い合わせとして捨てました: %+v", got)
	}
}

// hold を広げても、ETW に出ない問い合わせ（自前で UDP/53 を組み立てるトンネリング）は
// 必ず送ること。遅れるだけで、落ちてはいけない。
func TestDNSDedupeStillEmitsRawOnlyAtShippedHold(t *testing.T) {
	const name = "aGVsbG8.tunnel.evil.example"
	t0 := time.Unix(1000, 0)
	d := newDNSDedupe(dnsDedupeHold)
	d.holdRaw(q(name, "TXT"), t0)

	// hold の前には出さない（ETW を待っている）。
	if got := d.due(t0.Add(dnsDedupeHold - time.Millisecond)); len(got) != 0 {
		t.Errorf("hold の前に送りました: %+v", got)
	}
	// hold を過ぎたら必ず出す。
	got := d.due(t0.Add(dnsDedupeHold + 500*time.Millisecond))
	if len(got) != 1 || got[0].Query != name {
		t.Errorf("ETW に出ない問い合わせを落としました: %+v", got)
	}
}

// ★**ETW に出ない問い合わせの唯一の記録を消さないこと。**
//
// エージェント自身の接続先への TXT を ETW が t=0 に記録した後、**別のプロセス**が
// 同じ名前・種別の UDP/53 を自前で組み立てて t=3 秒に送る形。前者は
// cmd/agent/selfdns.go で送られないので、ここで後者を落とすと**サーバには
// どちらも届かない**（Codex の指摘、2026-12-01、PR #2166）。
//
// 照合の窓を ±hold にすると、hold を広げたぶんだけこの穴が広がる。
func TestDNSDedupeKeepsRawThatArrivedAfterETW(t *testing.T) {
	const name = "_grpc_config.203-0-113-10.nip.io"
	t0 := time.Unix(1000, 0)
	d := newDNSDedupe(dnsDedupeHold)
	d.sawETW(q(name, "TXT"), t0)                     // 本体の問い合わせ（送られない）
	d.holdRaw(q(name, "TXT"), t0.Add(3*time.Second)) // 別プロセスが自前で送った
	got := d.due(t0.Add(3*time.Second + dnsDedupeHold + time.Second))
	if len(got) != 1 || got[0].Query != name {
		t.Errorf("ETW より後に来た生ソケットの分を落としました（唯一の記録が消えます）: %+v", got)
	}
}

// 配送の順序のゆらぎ（ミリ秒の桁）は同じ問い合わせとして畳む。
func TestDNSDedupeAbsorbsDeliveryJitterWithinSkew(t *testing.T) {
	t0 := time.Unix(1000, 0)
	d := newDNSDedupe(dnsDedupeHold)
	// ETW の方が 100ms だけ先に見えた（skew の内側）。
	d.sawETW(q("example.com", "A"), t0.Add(-100*time.Millisecond))
	d.holdRaw(q("example.com", "A"), t0)
	if got := d.due(t0.Add(dnsDedupeHold + time.Second)); len(got) != 0 {
		t.Errorf("順序のゆらぎを別の問い合わせとして送りました: %+v", got)
	}
}

// 前側の縁は skew であって hold ではないこと。skew を超えて前にずれた ETW とは
// 突き合わせない（＝別の問い合わせとして送る）。
func TestDNSDedupeFrontEdgeIsSkewNotHold(t *testing.T) {
	t0 := time.Unix(1000, 0)
	gap := dnsDedupeSkew + 250*time.Millisecond
	if gap >= dnsDedupeHold {
		t.Fatalf("この試験は skew(%v)+250ms が hold(%v) より内側であることを前提にしています",
			dnsDedupeSkew, dnsDedupeHold)
	}
	d := newDNSDedupe(dnsDedupeHold)
	d.sawETW(q("example.com", "A"), t0.Add(-gap))
	d.holdRaw(q("example.com", "A"), t0)
	if got := d.due(t0.Add(dnsDedupeHold + time.Second)); len(got) != 1 {
		t.Errorf("前側の縁が hold のままです（%v 前の ETW と突き合わせました）: %+v", gap, got)
	}
}

// ★**後側の窓は、意図して「同じ問い合わせの重複」を落とす側に残してある。**
//
// ここを ETW の配送遅延より狭くすると、ETW 写しは必ず後から来るので畳めるものが
// 無くなり（＝生ソケットの写しを全部送る）、広げると別プロセスの自前の問い合わせの
// 唯一の記録を消す（Codex の指摘 2 件、PR #2166）。名前・種別・時刻では両者を
// 見分けられないので、**hold は配送の遅延の境界に置く**。この試験は、その選択が
// 事故で変わらないように縛るもの。
func TestDNSDedupeHoldStaysAtTheDeliveryBoundary(t *testing.T) {
	if dnsDedupeHold != 2*time.Second {
		t.Errorf("dnsDedupeHold = %v。広げると別プロセスの問い合わせの唯一の記録を消し、"+
			"狭めると畳めるものが無くなる（型の説明と dnsDedupeHold の注記）", dnsDedupeHold)
	}
	if dnsDedupeSkew >= dnsDedupeHold {
		t.Errorf("前側の幅 %v が後側 %v 以上です（前側は配送のゆらぎの分だけ）",
			dnsDedupeSkew, dnsDedupeHold)
	}
}
