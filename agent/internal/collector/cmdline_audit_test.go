package collector

import (
	"strings"
	"testing"
	"time"
)

// 4688 の XML（EvtRender の出力の形。Microsoft のスキーマどおり名前空間付き）。
func sample4688(pid, cmd string) string {
	return `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>` +
		`<System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID></System>` +
		`<EventData>` +
		`<Data Name='SubjectUserName'>WIN-ENDPOINT-02$</Data>` +
		`<Data Name='NewProcessId'>` + pid + `</Data>` +
		`<Data Name='NewProcessName'>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>` +
		`<Data Name='ProcessId'>0x1604</Data>` +
		`<Data Name='CommandLine'>` + cmd + `</Data>` +
		`</EventData></Event>`
}

func TestParseProcessCreation4688(t *testing.T) {
	cmd := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe "function Convert-GuidToCompressedGuid {` + strings.Repeat("x", 2600) + `}"`
	pid, got, ok := ParseProcessCreation4688(sample4688("0x1a2b", cmd))
	if !ok || pid != 0x1a2b || got != cmd {
		t.Fatalf("4688 を読めない: ok=%v pid=%#x len=%d", ok, pid, len(got))
	}
	// コマンドラインを含めないポリシーだと CommandLine は空で届く。補えないので ok=false。
	if _, _, ok := ParseProcessCreation4688(sample4688("0x1a2b", "")); ok {
		t.Error("CommandLine が空の 4688 を補う材料にした")
	}
	// 別のイベント ID は読まない。
	if _, _, ok := ParseProcessCreation4688(strings.Replace(sample4688("0x10", "a"), "4688", "4624", 1)); ok {
		t.Error("4688 以外を読んだ")
	}
}

func TestCmdlineAudit_FullOnlyWhenPrefixMatches(t *testing.T) {
	now := time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC)
	a := NewCmdlineAudit()
	a.now = func() time.Time { return now }

	full := `powershell.exe "` + strings.Repeat("y", 3000) + `"`
	etw := full[:ETWCommandLineCap]
	a.Put(5636, full)

	if got, ok := a.Full(5636, etw); !ok || got != full {
		t.Fatalf("切れた ETW の値を 4688 の全文で補わない: ok=%v len=%d", ok, len(got))
	}
	// 先頭が食い違う（pid の使い回し・別のプロセス）なら採らない。
	if _, ok := a.Full(5636, "cmd.exe /c "+strings.Repeat("z", 600)); ok {
		t.Error("先頭が違う全文を採った")
	}
	// 覚えていない pid。
	if _, ok := a.Full(7000, etw); ok {
		t.Error("覚えていない pid で全文を返した")
	}
	// 古い記録（TTL 超え）は使わない。
	now = now.Add(cmdlineAuditTTL + time.Second)
	if _, ok := a.Full(5636, etw); ok {
		t.Error("TTL を過ぎた記録で補った")
	}
}

func TestCmdlineAudit_ActiveOnlyWhen4688Arrives(t *testing.T) {
	now := time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC)
	a := NewCmdlineAudit()
	a.now = func() time.Time { return now }
	if a.Active() {
		t.Fatal("4688 が 1 件も来ていないのに有効と見た（監査が無い端末で毎回待たせる）")
	}
	a.Put(1, "x")
	if !a.Active() {
		t.Fatal("4688 が来たのに有効と見ない")
	}
	now = now.Add(cmdlineAuditActiveFor + time.Minute)
	if a.Active() {
		t.Error("長く届いていないのに有効と見た")
	}
	var nilA *CmdlineAudit
	if nilA.Active() {
		t.Error("nil で有効と見た")
	}
}

func TestCompleteFromAudit(t *testing.T) {
	full := `powershell.exe "` + strings.Repeat("q", 2000) + `"`
	etw := full[:ETWCommandLineCap]
	noSleep := func(time.Duration) {}

	// 既に覚えている → すぐ補う。
	a := NewCmdlineAudit()
	a.Put(42, full)
	evt := &ProcessEvent{PID: 42, CommandLine: etw}
	CompleteFromAudit(evt, a, 500*time.Millisecond, noSleep)
	if evt.CommandLine != full {
		t.Fatalf("覚えている全文で補わない: len=%d", len(evt.CommandLine))
	}

	// 監査が効いていない端末（4688 が 1 件も来ていない）→ 待たずに 512 のまま。
	b := NewCmdlineAudit()
	slept := 0
	evt = &ProcessEvent{PID: 42, CommandLine: etw}
	CompleteFromAudit(evt, b, 500*time.Millisecond, func(time.Duration) { slept++ })
	if slept != 0 || evt.CommandLine != etw {
		t.Errorf("監査の無い端末で待った（%d 回）か、値を変えた", slept)
	}

	// 監査は効いているが、この pid はまだ → 待つ間に届けば補う。
	c := NewCmdlineAudit()
	c.Put(1, "other")
	evt = &ProcessEvent{PID: 42, CommandLine: etw}
	calls := 0
	CompleteFromAudit(evt, c, 500*time.Millisecond, func(time.Duration) {
		calls++
		if calls == 3 {
			c.Put(42, full)
		}
	})
	if evt.CommandLine != full {
		t.Errorf("待つ間に届いた 4688 で補わない（%d 回待った）", calls)
	}

	// 届かなければ上限で諦める（ETW の処理を止め続けない）。
	d := NewCmdlineAudit()
	d.Put(1, "other")
	evt = &ProcessEvent{PID: 42, CommandLine: etw}
	n := 0
	CompleteFromAudit(evt, d, 500*time.Millisecond, func(time.Duration) { n++ })
	if n > 11 || evt.CommandLine != etw {
		t.Errorf("上限を超えて待った（%d 回）か値を変えた", n)
	}

	// 切れていない値には触らない。
	evt = &ProcessEvent{PID: 42, CommandLine: "short"}
	CompleteFromAudit(evt, a, 500*time.Millisecond, noSleep)
	if evt.CommandLine != "short" {
		t.Error("切れていない値を書き換えた")
	}
}
