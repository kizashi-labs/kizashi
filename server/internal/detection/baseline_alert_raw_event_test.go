package detection

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/behavioral"

	"github.com/edr-platform/server/internal/srcscan"
)

// 行動ベースラインのアラートに、きっかけのプロセス開始イベントが残る。
//
// 実測 (2026-11-05, 検証 EC2): baseline の 7 日分 16 件がすべて raw_event 無しだった。
// 説明文は「実行元=/home/ubuntu/measure-verification.sh」までは言うが、
// コマンドライン・親・ユーザーは画面にも調査にも出なかった。同じ 1 件のイベントから
// 鳴る Sigma・IOC のアラートには残っている。下の flat は、そのとき鳴った 1 件の形を写したもの。
func TestBaselineAlertCarriesTheTriggeringEvent(t *testing.T) {
	flat := map[string]interface{}{
		"type":         "process",
		"agent_id":     "9ed28fec-3e61-4f7f-8626-d1a782e6ae9c",
		"pid":          float64(2971901),
		"ppid":         float64(2971880),
		"process_name": "measure-verific",
		"image_path":   "/home/ubuntu/measure-verification.sh",
		"command_line": "bash /home/ubuntu/measure-verification.sh --window 180",
		"parent_image": "/usr/bin/sudo",
		"username":     "ubuntu",
	}
	alert := buildBaselineAlert(&behavioral.AnomalyEvent{AlertSeverity: 4},
		"9ed28fec-3e61-4f7f-8626-d1a782e6ae9c", "ip-10-0-0-10", "linux", "measure-verific", flat)

	if len(alert.RawEvent) == 0 {
		t.Fatal("RawEvent が空。どのコマンドラインで鳴ったのかがアラートから読めない")
	}
	var got map[string]interface{}
	if err := json.Unmarshal(alert.RawEvent, &got); err != nil {
		t.Fatalf("RawEvent が JSON ではない: %v", err)
	}
	for _, k := range []string{"command_line", "parent_image", "image_path", "username", "pid"} {
		if got[k] != flat[k] {
			t.Errorf("RawEvent の %s = %v, want %v", k, got[k], flat[k])
		}
	}

	// イベントが無い呼び出し（テストなど）では空のまま。作り物を詰めない。
	if a := buildBaselineAlert(&behavioral.AnomalyEvent{AlertSeverity: 4},
		"a", "h", "linux", "p", nil); len(a.RawEvent) != 0 {
		t.Errorf("イベント無しで RawEvent = %s", a.RawEvent)
	}
}

// **呼び出し側も** 判定したイベントを渡していること。組み立てだけ直しても、
// 呼び出しが nil を渡せば本番では空のまま（上のテストは通ったまま）。
func TestBaselineAlertCallSitePassesFlatEvent(t *testing.T) {
	src, err := os.ReadFile("engine.go")
	if err != nil {
		t.Fatal(err)
	}
	const want = "eventEnvelope.Hostname, eventEnvelope.Platform, childProc, flatEvent)"
	if n := strings.Count(srcscan.Code(src), "buildBaselineAlert(anom,"); n != 1 {
		t.Fatalf("engine.go の buildBaselineAlert の呼び出しが %d 個（1 個のはず）。このテストを見直すこと", n)
	}
	if !strings.Contains(srcscan.Code(src), want) {
		t.Errorf("engine.go の buildBaselineAlert の呼び出しが flatEvent を渡していない（want %q）", want)
	}
}
