//go:build windows

package windows

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/pidcache"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

func kernelProcEvent(op uint8, pid, ppid uint32, image string, at time.Time) *etw.Event {
	return &etw.Event{
		System: etw.EventSystem{
			Opcode:      etw.EventOpcode{Value: op},
			TimeCreated: etw.EventTimeCreated{SystemTime: at},
		},
		EventData: map[string]string{
			"ProcessId":     fmt.Sprint(pid),
			"ParentId":      fmt.Sprint(ppid),
			"ImageFileName": image,
		},
	}
}

// ETW の callback は補完を待たずに戻り、親と開始時刻はその場で覚える（台帳 P1-22、案 A）。
// 2026-12-01 の再現では、補完を callback の中で順に行っていたため、ProcessStart が
// スレッドより 3.8〜4.2 秒遅れて処理され、子の最初のスレッドが 450 件送られた。
func TestKernelProcessCallbackDoesNotWaitForEnrichment(t *testing.T) {
	out := make(chan collector.ProcessEvent, 16)
	c := &ETWProcessCollector{out: out}
	// 補完の goroutine は起こさない（列に積まれたまま＝補完が詰まっている状態）。
	c.enrichQ = newEnrichQueue()

	pid, ppid := uint32(4_910_000), uint32(4_910_001)
	at := time.Now()
	done := make(chan struct{})
	go func() {
		c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, pid, ppid, `cmd.exe`, at))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("callback が補完を待って戻らない")
	}
	if got := pidcache.Default.ClaimInitialThread(ppid, pid, at.Add(time.Millisecond), initialThreadWindow); got != pidcache.Initial {
		t.Errorf("補完の前に親と開始時刻を覚えていない: %v", got)
	}
	if n := c.enrichQ.len(); n != 1 {
		t.Errorf("補完の列に積まれていない（%d 件）", n)
	}
}

// 補完の列が溢れても callback は止まらず、**順序は保ったまま**補完だけを飛ばす
// （PR #2169 のレビュー）。溢れた分をその場で送ると、列に残った古い create を
// 新しい terminate が追い越す。
func TestEnrichQueueOverflowKeepsOrder(t *testing.T) {
	out := make(chan collector.ProcessEvent, 16)
	q := newEnrichQueue()
	q.softCap = 1 // 2 件目から溢れる
	c := &ETWProcessCollector{out: out, enrichQ: q}
	over0 := procEnrichOverflow.Load()

	pid := uint32(4_920_000)
	at := time.Now()
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, pid, 4_920_001, `cmd.exe`, at))
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, pid, 0, ``, at.Add(time.Millisecond)))

	if got := procEnrichOverflow.Load() - over0; got != 1 {
		t.Errorf("proc_enrich_overflow の増分 = %d、期待 1", got)
	}
	select {
	case e := <-out:
		t.Fatalf("溢れた分が列を飛ばして先に送られた: %+v", e)
	default:
	}
	items := q.take()
	if len(items) != 2 || items[0].evt.Action != "create" || items[1].evt.Action != "terminate" {
		t.Fatalf("列の順序が違う: %+v", items)
	}
	if items[0].skipEnrich || !items[1].skipEnrich {
		t.Errorf("補完を飛ばす印の付き方が違う: create=%v terminate=%v", items[0].skipEnrich, items[1].skipEnrich)
	}
}

// hardCap を超えた分は捨てて数え、callback は止まらない。
func TestEnrichQueueHardCapDrops(t *testing.T) {
	q := newEnrichQueue()
	q.softCap, q.hardCap = 1, 1
	c := &ETWProcessCollector{out: make(chan collector.ProcessEvent, 4), enrichQ: q}
	drop0 := procEnrichDropped.Load()
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, 4_925_000, 1, `a.exe`, time.Now()))
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, 4_925_001, 1, `b.exe`, time.Now()))
	if got := procEnrichDropped.Load() - drop0; got != 1 {
		t.Errorf("proc_enrich_dropped の増分 = %d、期待 1", got)
	}
	if n := q.len(); n != 1 {
		t.Errorf("列の長さ = %d、期待 1", n)
	}
}

// create と terminate は同じ列を通るので、補完が遅れても順序が入れ替わらない。
// 終了の印は callback の中で付き、後から届く補完が記録を生き返らせない。
func TestEnrichWorkerKeepsOrderAndExitMark(t *testing.T) {
	out := make(chan collector.ProcessEvent, 16)
	c := &ETWProcessCollector{out: out}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := newEnrichQueue()
	c.enrichQ = q
	c.startEnrichWorker(ctx, q)

	pid, ppid := uint32(4_930_000), uint32(4_930_001)
	at := time.Now().Add(-time.Second)
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, pid, ppid, `cmd.exe`, at))
	c.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, pid, 0, ``, at.Add(time.Millisecond)))

	var got []string
	deadline := time.After(10 * time.Second)
	for len(got) < 2 {
		select {
		case e := <-out:
			got = append(got, e.Action)
		case <-deadline:
			t.Fatalf("送り出しが届かない: %v", got)
		}
	}
	if got[0] != "create" || got[1] != "terminate" {
		t.Errorf("順序が入れ替わった: %v", got)
	}
	if !pidcache.Default.ExitedBefore(pid, time.Now()) {
		t.Error("補完の後で終了の印が消えた（RememberStart で覚え直した）")
	}
}

// 止める合図が出たら、取り出した残りを片付けずに 1 件ごとに止まる（PR #2169 のレビュー）。
// 合図と溜まった分が同時に見えると select はどちらかを選ぶので、何度か繰り返して
// 「残りを送らずに止まる」ことを確かめる。
func TestEnrichWorkerStopsBetweenEvents(t *testing.T) {
	for i := 0; i < 20; i++ {
		out := make(chan collector.ProcessEvent, 16)
		c := &ETWProcessCollector{out: out}
		q := newEnrichQueue()
		for j := 0; j < 5; j++ {
			q.push(pendingProcEvent{evt: collector.ProcessEvent{PID: uint32(4_940_000 + j), Action: "terminate"}})
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		done := make(chan struct{})
		go func() { c.runEnrichWorker(ctx, q); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("止める合図の後も補完を続けている")
		}
		if n := len(out); n != 0 {
			t.Fatalf("止める合図の後に %d 件送った（取り出した分を最後まで片付けている）", n)
		}
	}
}

// 処理の遅れの最小値は、ETW の時計が進んでいれば負になり、区切りごとに戻る。
func TestProcStartLagMinShowsAnETWClockRunningAhead(t *testing.T) {
	resetProcStartLagMin()
	if _, ok := procStartLagMin(); ok {
		t.Fatal("戻した直後に値がある")
	}
	if got := procStartLagMinArg(); got != "none" {
		t.Errorf("測っていない区切り = %v、期待 none（0 は「ずれ 0」と読める）", got)
	}
	noteProcStartLag(800 * time.Millisecond)
	noteProcStartLag(-1500 * time.Millisecond) // ETW の時計が 1.5 秒進んでいる
	noteProcStartLag(200 * time.Millisecond)
	if v, ok := procStartLagMin(); !ok || v != -1500 {
		t.Errorf("最小値 = %d (%v)、期待 -1500", v, ok)
	}
	resetProcStartLagMin()
	if _, ok := procStartLagMin(); ok {
		t.Error("区切りで戻らない")
	}
}
