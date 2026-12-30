package detection

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// create_remote_thread を「入力が来ないのが設計どおり」に入れた前提を、
// agent のソースで確かめる（台帳 P1-22、2026-12-08）。
//
// 除外してよいのは、**センサーの死を端末側が別に見ている**からである。
// RemoteThread の ETW セッションが「捨てる前に数えた件数」で沈黙の見張りに
// 登録されていなければ、除外は 105 日黙った 0x2 の形をもう一度見えなくする。
//
//  1. thread_etw.go が registerETWLiveness に remoteThreadETWDelivered を渡す
//  2. remoteThreadETWDelivered を、捨てる判定より前に足している
//  3. 見張りの閾値が「常に流れる」側（etwSilentAlwaysFlowing）
//
// どれかが崩れたら、除外を外すか、別の見張りを用意すること。
func TestCreateRemoteThreadExemptionRestsOnAgentLiveness(t *testing.T) {
	if ExemptReason("create_remote_thread") == "" {
		t.Skip("create_remote_thread は除外されていない（この前提を確かめる必要が無い）")
	}
	path := filepath.Join("..", "..", "..", "agent", "internal", "platform", "windows", "thread_etw.go")
	code, err := srcscan.ReadCode(path)
	if err != nil {
		t.Fatalf("agent のソースを読めません（%s）: %v。除外の前提を確かめられないので赤にする", path, err)
	}

	reg := regexp.MustCompile(`registerETWLiveness\(\s*ctx\s*,\s*remoteThreadSessionName\s*,\s*sensorETWThread\s*,\s*etwSilentAlwaysFlowing\s*,\s*remoteThreadETWDelivered\.Load\s*\)`)
	if !reg.MatchString(code) {
		t.Error("RemoteThread の ETW セッションが、捨てる前の件数（remoteThreadETWDelivered）で" +
			"「常に流れる」閾値の沈黙の見張りに登録されていません。" +
			"このままでは create_remote_thread の除外が、センサーの死を誰にも見えなくします")
	}

	// 足す位置: 受け取りのコールバックで、最初の return より前。
	add := strings.Index(code, "remoteThreadETWDelivered.Add(1)")
	if add < 0 {
		t.Fatal("remoteThreadETWDelivered を足している箇所がありません。見張りが常に 0 を読みます")
	}
	head := code[:add]
	fn := strings.LastIndex(head, "func")
	if fn < 0 {
		t.Fatal("remoteThreadETWDelivered.Add(1) を囲む関数が見つかりません")
	}
	if strings.Contains(head[fn:], "return") {
		t.Error("remoteThreadETWDelivered.Add(1) より前に return があります。" +
			"捨てた分を数えないと、1.4.56 以降の静かな端末で見張りが「沈黙」と誤報するか、" +
			"逆に絞り込みの後ろで数えることになり、見張りの意味が変わります")
	}
}
