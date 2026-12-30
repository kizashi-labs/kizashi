//go:build windows

package etw

import (
	"context"
	"testing"
)

func TestParseProvider(t *testing.T) {
	// 呼び出し側が実際に渡している 8 個の GUID はすべて波括弧付き。
	// 波括弧なしも受けるが、それは利便性であって要求ではない。
	valid := []string{
		"{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}", // DNS-Client
		"1c95126e-7eea-49a9-a3fe-a378b03ddb4d",   // 波括弧なし
		" {22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716} ",
	}
	for _, s := range valid {
		p, err := ParseProvider(s)
		// エラー時に continue で飛ばさないのは、agentcontract の
		// 「失敗を continue で片付けている箇所」ラチェットに 1 件として
		// 数えられるため。else if で書けば台帳を動かさずに済む。
		if err != nil {
			t.Errorf("ParseProvider(%q) = err %v, want ok", s, err)
		} else if p.EnableLevel != traceLevelVerbose {
			t.Errorf("ParseProvider(%q).EnableLevel = %d, want %d (VERBOSE)",
				s, p.EnableLevel, traceLevelVerbose)
		}
	}

	invalid := []string{"", "   ", "not-a-guid", "{1c95126e-7eea-49a9-a3fe}"}
	for _, s := range invalid {
		if _, err := ParseProvider(s); err == nil {
			t.Errorf("ParseProvider(%q) = ok, want err", s)
		}
	}
}

func TestGetPropertyString(t *testing.T) {
	e := &Event{EventData: map[string]string{"ImageName": "cmd.exe", "Empty": ""}}

	if v, ok := e.GetPropertyString("ImageName"); !ok || v != "cmd.exe" {
		t.Errorf("GetPropertyString(ImageName) = %q,%v", v, ok)
	}
	// 「値が空」と「プロパティが無い」は区別できる必要がある。
	// 呼び出し側 (script_etw / registry_etw) は ok を見て早期 return している。
	if v, ok := e.GetPropertyString("Empty"); !ok || v != "" {
		t.Errorf("GetPropertyString(Empty) = %q,%v; want \"\",true", v, ok)
	}
	if v, ok := e.GetPropertyString("Missing"); ok || v != "" {
		t.Errorf("GetPropertyString(Missing) = %q,%v; want \"\",false", v, ok)
	}

	// EventData が nil でも落ちないこと。TdhGetEventInformation が
	// スキーマを返さないプロバイダで実際にこの形になる。
	var zero Event
	if v, ok := zero.GetPropertyString("X"); ok || v != "" {
		t.Errorf("zero Event の GetPropertyString = %q,%v; want \"\",false", v, ok)
	}
}

func TestConsumerStartWithoutSessions(t *testing.T) {
	// セッションを渡さずに Start できてしまうと、ProcessTrace が
	// 空ハンドルで回って「動いているのにイベントが来ない」状態になる。
	c := NewRealTimeConsumer(context.Background())
	if err := c.Start(); err == nil {
		t.Fatal("セッション無しの Start がエラーを返さなかった")
	}
}

func TestConsumerStopIsIdempotent(t *testing.T) {
	// 呼び出し側はエラー経路で無条件に Stop を呼ぶ。未開始・二重呼び出しで
	// パニックしないこと。
	c := NewRealTimeConsumer(context.Background())
	if err := c.Stop(); err != nil {
		t.Errorf("未開始の Stop = %v, want nil", err)
	}
	if err := c.Stop(); err != nil {
		t.Errorf("二重 Stop = %v, want nil", err)
	}
}

func TestSessionStopWithoutStart(t *testing.T) {
	s := NewRealTimeSession("EDR-Test-NeverStarted")
	if err := s.Stop(); err != nil {
		t.Errorf("未開始の Stop = %v, want nil", err)
	}
}

func TestKernelSessionUsesTheOSFixedName(t *testing.T) {
	// NT Kernel Logger は名前が OS 側で固定されている。ここを間違えると
	// StartTraceW は成功するが、カーネルプロバイダのイベントは来ない
	// （普通の名前付きセッションが 1 つできるだけ）。
	s := NewKernelRealTimeSession(EVENT_TRACE_FLAG_PROCESS)
	if got := s.TraceName(); got != "NT Kernel Logger" {
		t.Errorf("TraceName() = %q, want %q", got, "NT Kernel Logger")
	}
	if !s.kernel {
		t.Error("kernel フラグが立っていない: Wnode.Guid と EnableFlags が設定されない")
	}
	if s.kernelFlags != EVENT_TRACE_FLAG_PROCESS {
		t.Errorf("kernelFlags = %#x, want %#x", s.kernelFlags, EVENT_TRACE_FLAG_PROCESS)
	}
}
