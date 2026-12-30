package detection

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/srcscan"
)

// 自動隔離とその失敗を通知チャンネルへ送る（台帳 P4-18）。
//
// どちらも深刻度 10 で、SOC が今すぐ知るべき事象なのに、2026-12-04 まで
// alerts に書くだけで誰にも届いていなかった（書き手 28 ファイルのうち、
// 通知の後段を持たない側の表に「未調査」として載っていた）。

func TestAutoIsolationIsNotified(t *testing.T) {
	n := newRecordingNotifier()
	m, _, saved := monitorWithFake()
	m.WithNotifier(n)

	m.applyIsolations(context.Background(), []riskMatch{{agentID: "agent-1", riskScore: 95}})

	got := n.wait(t)
	if len(*saved) != 1 {
		t.Fatalf("アラートが %d 件（want 1）", len(*saved))
	}
	if got.AlertID != (*saved)[0].ID || got.Severity != 10 || got.Hostname != "agent-1" {
		t.Errorf("通知の中身が書いたアラートと合いません: %+v", got)
	}
}

// 隔離できなかった方が急ぐ。端末はまだネットワークに居る。
func TestFailedIsolationIsNotified(t *testing.T) {
	n := newRecordingNotifier()
	m, _, _ := monitorWithFake("agent-1")
	m.WithNotifier(n)

	m.applyIsolations(context.Background(), []riskMatch{{agentID: "agent-1", riskScore: 95}})

	got := n.wait(t)
	if !strings.Contains(got.Title, "失敗") || got.Severity != 10 {
		t.Errorf("隔離の失敗が通知されていません: %+v", got)
	}
	// 2 分ごとの再試行で同じ失敗を送り直さない（markFailed が黙らせる）。
	m.applyIsolations(context.Background(), []riskMatch{{agentID: "agent-1", riskScore: 95}})
	n.silentFor(t, 200*time.Millisecond)
}

// 書けなかったアラートは送らない（通知のリンク先が無い）。
func TestUnsavedAlertIsNotNotified(t *testing.T) {
	n := newRecordingNotifier()
	m, _, _ := monitorWithFake()
	m.saveAlertFn = func(*StoredAlert) error { return errors.New("db down") }
	m.WithNotifier(n)

	m.applyIsolations(context.Background(), []riskMatch{{agentID: "agent-1", riskScore: 95}})
	n.silentFor(t, 200*time.Millisecond)
}

func TestRiskActionWithoutNotifierDoesNotPanic(t *testing.T) {
	m, _, saved := monitorWithFake()
	m.applyIsolations(context.Background(), []riskMatch{{agentID: "agent-1", riskScore: 95}})
	if len(*saved) != 1 {
		t.Fatalf("通知先が無いとアラートまで書かれなくなっています（%d 件）", len(*saved))
	}
}

// cmd/detection で繋いでいること（繋がないと上の試験が通っても本番では届かない）。
func TestDetectionWiresTheRiskActionNotifier(t *testing.T) {
	// srcscan.ReadCode: 注記に同じ文字列があっても満たされないように（台帳 P4-22）。
	src, err := srcscan.ReadCode("../../cmd/detection/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "NewRiskActionMonitor(pool, storeAdp).WithNotifier(dispatcher)") {
		t.Error("cmd/detection/main.go がリスクスコア自動隔離に通知先を渡していません")
	}
}
