//go:build windows

package windows

import (
	"testing"
	"time"
)

// UDP を素朴に流すと、データグラム 1 個につき 1 件になる。ここで固定したいのは
// 「同じフローの続きは黙る」「別のフローは黙らない」「途切れたら再開を報告する」
// の 3 つで、**どれか 1 つ間違えると、鳴りすぎるか、鳴らなくなる**。

func resetUDPFlows() {
	udpFlowMu.Lock()
	udpFlowSeen = make(map[udpFlowKey]time.Time, 256)
	udpFlowMu.Unlock()
}

func TestUDPFlowReportsOnceThenStaysQuiet(t *testing.T) {
	resetUDPFlows()
	now := time.Now()

	if !shouldEmitUDPFlow("10.0.0.1", 50000, "8.8.8.8", 53, now) {
		t.Fatal("初回が報告されていません")
	}
	// 同じ端点の続き。DNS の 1 往復でも複数のデータグラムが飛ぶ。
	for i := 1; i <= 20; i++ {
		if shouldEmitUDPFlow("10.0.0.1", 50000, "8.8.8.8", 53, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("%d 個目のデータグラムで再び報告しています", i)
		}
	}
}

// 端点が 1 つでも違えば別のフローである。**まとめすぎると、別の相手への通信を
// 見落とす。**
func TestUDPFlowSeparatesDifferentEndpoints(t *testing.T) {
	resetUDPFlows()
	now := time.Now()

	base := shouldEmitUDPFlow("10.0.0.1", 50000, "8.8.8.8", 53, now)
	if !base {
		t.Fatal("初回が報告されていません")
	}
	for _, tc := range []struct {
		name  string
		src   string
		sport uint16
		dst   string
		dport uint16
	}{
		{"宛先 IP が違う", "10.0.0.1", 50000, "1.1.1.1", 53},
		{"宛先ポートが違う", "10.0.0.1", 50000, "8.8.8.8", 123},
		{"送信元ポートが違う", "10.0.0.1", 50001, "8.8.8.8", 53},
		{"送信元 IP が違う", "10.0.0.2", 50000, "8.8.8.8", 53},
	} {
		if !shouldEmitUDPFlow(tc.src, tc.sport, tc.dst, tc.dport, now) {
			t.Errorf("%s のフローが報告されていません", tc.name)
		}
	}
}

// ★ 期限が切れたら、また報告する。
//
// **滑走窓にしてはいけない。** 続いている間ずっと期限を延ばす作りにすると、
// 鳴り止まない通信（ビーコン・常時接続）を**二度と報告しなくなる**。
func TestUDPFlowReportsAgainAfterTheFlowWentQuiet(t *testing.T) {
	resetUDPFlows()
	now := time.Now()

	shouldEmitUDPFlow("10.0.0.1", 50000, "8.8.8.8", 53, now)
	// 期限内は黙る。
	if shouldEmitUDPFlow("10.0.0.1", 50000, "8.8.8.8", 53, now.Add(udpFlowTTL-time.Second)) {
		t.Fatal("期限内なのに報告しています")
	}
	// 期限を越えたら、新しいフローとして報告する。
	if !shouldEmitUDPFlow("10.0.0.1", 50000, "8.8.8.8", 53, now.Add(udpFlowTTL+time.Second)) {
		t.Fatal("期限切れ後に再開を報告していません")
	}
}

// ホスト全体の UDP が通るので、上限が無いと際限なく太る。
func TestUDPFlowIsBounded(t *testing.T) {
	resetUDPFlows()
	now := time.Now()

	for i := 0; i < udpFlowMax+2000; i++ {
		shouldEmitUDPFlow("10.0.0.1", uint16(i%65535), "8.8.8.8", uint16((i/65535)+1), now)
	}

	udpFlowMu.Lock()
	n := len(udpFlowSeen)
	udpFlowMu.Unlock()

	if n > udpFlowMax {
		t.Fatalf("フローの記憶が上限を超えています: %d > %d", n, udpFlowMax)
	}
}
