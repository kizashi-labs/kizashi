package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/tamper"
)

// 所見は 1 回の報告につき 1 件だけ送る。
//
// 以前は送信に加えてディスクへも置いていたが、それは「リングバッファがメモリ
// 上にある」という誤読に基づいていた（実際はディスク上）。二重書きは所見を
// 2 件ずつにしただけだった (#1252)。**1 回の kill が 2 件になると、件数が
// 攻撃の回数を表さなくなる。**
func TestWatchdogReporterSendsExactlyOnce(t *testing.T) {
	var sent []tamper.Payload
	report := watchdogReporter(func(p tamper.Payload) { sent = append(sent, p) })
	report(4242, "ウォッチドッグのプロセスが消滅しました")

	if len(sent) != 1 {
		t.Fatalf("1 回の報告は 1 件のはず: %d 件", len(sent))
	}
	p := sent[0]
	if p.TamperType != tamper.TypeWatchdogMissing {
		t.Errorf("tamper_type が違います: %s", p.TamperType)
	}
	if p.TargetPID != 4242 {
		t.Errorf("target_pid が違います: %d", p.TargetPID)
	}
	// enforced は常に false。「拒否できなかった」の意味であって、復帰の有無ではない。
	if p.Enforced {
		t.Error("enforced は false のはず（復帰しても kill は拒否していない）")
	}
}

// **ディスクへは書かない。** 書くと次の起動の排出で同じ所見がもう 1 件出る。
func TestWatchdogReporterDoesNotSpool(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir) // 万一カレントに書いても拾えるように
	report := watchdogReporter(func(tamper.Payload) {})
	report(4242, "ウォッチドッグのプロセスが消滅しました")

	if _, err := os.Stat(filepath.Join(dir, "tamper-spool.jsonl")); err == nil {
		t.Fatal("スプールに書いています。次の起動で同じ所見が二重に送られる")
	}
}
