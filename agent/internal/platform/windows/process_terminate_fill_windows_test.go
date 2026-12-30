//go:build windows

package windows

import (
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// terminate は、同じ PID の create で分かった名前・パス・親・利用者名を持って送る
// （台帳 P4-14、2026-12-11 実測: Windows の terminate はこれらが全部空だった）。
// 列（enrichQ）を通さず callback の中で順に処理させ、create → terminate の順を固定する。
func TestTerminateCarriesWhatTheCreateKnew(t *testing.T) {
	out := make(chan collector.ProcessEvent, 8)
	c := &ETWProcessCollector{out: out}
	pid, ppid := uint32(4_930_000), uint32(4_930_001)
	at := time.Now()
	ev := kernelProcEvent(kpOpcodeStart, pid, ppid, `C:\Windows\System32\cmd.exe`, at)
	ev.EventData["UserSID"] = "S-1-5-18" // SYSTEM（終わったプロセスでも SID から引ける）
	c.handleKernelProcessEvent(ev)
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, pid, 0, ``, at.Add(time.Second)))

	create, term := <-out, <-out
	if create.Action != "create" || term.Action != "terminate" {
		t.Fatalf("順序: %q → %q", create.Action, term.Action)
	}
	if create.Username == "" {
		t.Fatal("前提が崩れている: create に利用者名が付いていない（UserSID から引けていない）")
	}
	if term.Username != create.Username || term.ProcessName != create.ProcessName ||
		term.ImagePath != create.ImagePath || term.PPID != ppid {
		t.Fatalf("terminate が create の素性を持っていない:\n create=%+v\n term=%+v", create, term)
	}

	// 覚えは terminate で消える。同じ PID の 2 度目の terminate（取りこぼした create の
	// 後など）に、終わった持ち主の名前を付けてはいけない。
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, pid, 0, ``, at.Add(2*time.Second)))
	if again := <-out; again.Username != "" || again.ProcessName != "" {
		t.Fatalf("消したはずの持ち主を返した: %+v", again)
	}
}

// PID が使い回されたら、terminate は**新しい持ち主**の素性を持つ。
func TestTerminateAfterPIDReuseCarriesTheNewOwner(t *testing.T) {
	out := make(chan collector.ProcessEvent, 8)
	c := &ETWProcessCollector{out: out}
	pid := uint32(4_931_000)
	at := time.Now()
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, pid, 1, `C:\a\old.exe`, at))
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, pid, 2, `C:\b\new.exe`, at.Add(time.Second)))
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, pid, 0, ``, at.Add(2*time.Second)))
	<-out
	<-out
	if term := <-out; term.ProcessName != "new.exe" || term.PPID != 2 {
		t.Fatalf("前の持ち主を返した: %+v", term)
	}
}

// 上限に当たったら覚えない（数える）。terminate を取りこぼし続けても膨らまない。
func TestLiveProcsStopsAtTheCap(t *testing.T) {
	var l liveProcs
	for i := uint32(1); i <= liveProcsCap+10; i++ {
		l.remember(collector.ProcessEvent{PID: i, ProcessName: "x.exe"}, 0)
	}
	if len(l.m) != liveProcsCap || l.full.Load() != 10 {
		t.Fatalf("len=%d full=%d", len(l.m), l.full.Load())
	}
}

// 前の持ち主の終了と次の持ち主の起動を両方取りこぼしたら、次の持ち主の終了に
// 前の持ち主の素性を付けない（PR #2447 のレビュー）。列の hardCap で捨てる経路を
// そのまま通す。
func TestTerminateAfterLostEventsDoesNotCarryTheOldOwner(t *testing.T) {
	out := make(chan collector.ProcessEvent, 8)
	c := &ETWProcessCollector{out: out}
	q := newEnrichQueue()
	q.hardCap = 1
	c.enrichQ = q
	drain := func() {
		for _, p := range q.take() {
			c.finishProcEvent(p, false)
		}
	}
	pid := uint32(4_932_000)
	at := time.Now()
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, pid, 1, `C:\a\old.exe`, at))                    // 列に積まれる
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, pid, 0, ``, at.Add(time.Second)))                 // 捨てられる
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, pid, 2, `C:\b\new.exe`, at.Add(2*time.Second))) // 捨てられる
	drain()
	<-out // old の create
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, pid, 0, ``, at.Add(3*time.Second)))
	drain()
	if term := <-out; term.ProcessName != "" || term.ImagePath != "" || term.PPID != 0 {
		t.Fatalf("取りこぼしの後の終了に、前の持ち主の素性を付けた: %+v", term)
	}

	// 対照: 取りこぼしが無ければ付く。
	pid2 := uint32(4_932_001)
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, pid2, 3, `C:\c\x.exe`, at))
	drain()
	<-out
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, pid2, 0, ``, at.Add(time.Second)))
	drain()
	if term := <-out; term.ProcessName != "x.exe" {
		t.Fatalf("前提: 取りこぼしが無ければ素性が付くはず: %+v", term)
	}
}
