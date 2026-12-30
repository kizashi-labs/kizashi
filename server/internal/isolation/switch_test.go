package isolation

import (
	"context"
	"strings"
	"testing"
	"time"
)

// ─── 運用者のスイッチ（P5-41） ────────────────────────────────

type fakeSwitchReader struct {
	enabled bool
	known   bool
	calls   int
	err     bool
}

func (f *fakeSwitchReader) AutoResponseEnabled(context.Context) (bool, bool) {
	f.calls++
	if f.err {
		return false, false
	}
	return f.enabled, f.known
}

// ★★画面のスイッチを切ったら、無人経路の隔離が止まること。
//
// これが順 35 の本体である。`settings.auto_response_enabled` は migration 001
// から在り、画面（settings/page.tsx）が PUT /api/v1/settings で書き、
// サーバのインストーラが端末の config.toml にも同じ鍵を書いていたのに、
// **Go のコードはどれも読んでいなかった**（2026-11-24 に走査で確認）。
// 実際に止めていたのは環境変数 AUTO_RESPONSE_ENABLED だけで、画面で
// 「自動応答」を切った運用者は**何も止めていなかった**。
func TestTheOperatorSwitchStopsUnattendedIsolation(t *testing.T) {
	cmds := &fakeSender{}
	g := New(cmds, &fakeRecorder{}, Config{
		UnattendedEnabled: true, // 配備は許している
		UnattendedSwitch:  func() (bool, bool) { return false, true },
	})

	res, err := g.Isolate(context.Background(), Request{
		AgentID: "a-1", Origin: OriginRule, Reason: "test",
	})
	if err != nil {
		t.Fatalf("抑止は error ではないこと: %v", err)
	}
	if res.Outcome != OutcomeDisabled {
		t.Errorf("Outcome = %v, want %v（画面のスイッチで止まること）", res.Outcome, OutcomeDisabled)
	}
	if len(cmds.isolated) != 0 {
		t.Errorf("隔離コマンドを %d 件送っています。止まっていません", len(cmds.isolated))
	}
	// 理由が「どちらのスイッチで止まったか」を言うこと。環境変数の既定で
	// 止まったのと区別できないと、運用者は設定を直せない。
	if res.Reason == "" || !strings.Contains(res.Reason, "設定") {
		t.Errorf("Reason = %q —— 画面の設定で止まったと分かること", res.Reason)
	}
}

// ★手動隔離は止めないこと。スイッチは「自動応答」であって、人の意思ではない。
func TestTheOperatorSwitchDoesNotBlockManualIsolation(t *testing.T) {
	cmds := &fakeSender{}
	g := New(cmds, &fakeRecorder{}, Config{
		UnattendedEnabled: true,
		UnattendedSwitch:  func() (bool, bool) { return false, true },
	})

	res, err := g.Isolate(context.Background(), Request{
		AgentID: "a-1", Origin: OriginManual, TriggeredBy: "admin", Reason: "手動",
	})
	if err != nil {
		t.Fatalf("Isolate: %v", err)
	}
	if res.Outcome == OutcomeDisabled {
		t.Error("手動隔離が止まっています。スイッチは無人経路だけに効くこと")
	}
	if len(cmds.isolated) != 1 {
		t.Errorf("送った隔離コマンド = %d, want 1", len(cmds.isolated))
	}
}

// ★★スイッチが「入」でも、配備が切っていれば入らないこと（AND）。
//
// AUTO_RESPONSE_ENABLED=false は配備の意思で、**意図して自動隔離を止めてある
// 箱が実在する**（docker-compose.demo.yml、fp-soak.yml、.env.prod.example）。
// 画面の一押しでそこに自動隔離が戻ると、デモ環境や誤検知の計測が端末を
// 落とし始める。
func TestTheScreenCannotTurnAutomationBackOnWhenTheDeploymentDisabledIt(t *testing.T) {
	cmds := &fakeSender{}
	g := New(cmds, &fakeRecorder{}, Config{
		UnattendedEnabled: false,                                     // 配備が切っている
		UnattendedSwitch:  func() (bool, bool) { return true, true }, // 画面は「入」
	})

	res, _ := g.Isolate(context.Background(), Request{
		AgentID: "a-1", Origin: OriginRule, Reason: "test",
	})
	if res.Outcome != OutcomeDisabled {
		t.Errorf("Outcome = %v, want %v（配備が切っていれば画面からは戻せないこと）",
			res.Outcome, OutcomeDisabled)
	}
	if len(cmds.isolated) != 0 {
		t.Errorf("隔離コマンドを %d 件送っています", len(cmds.isolated))
	}
	if !strings.Contains(res.Reason, "AUTO_RESPONSE_ENABLED") {
		t.Errorf("Reason = %q —— 配備の既定で止まったと分かること", res.Reason)
	}
}

// ★★スイッチが読めないときは、配備の既定のまま動くこと。
//
// 読めなかったことを「off と言われた」に倒すと、**DB が一瞬読めないだけで
// 保護が黙って止まる**。P5-40（壊れた控えで 2 つのセンサーが黙る）と同じ規則。
func TestAnUnreadableSwitchLeavesTheDeploymentDefaultInForce(t *testing.T) {
	cmds := &fakeSender{}
	g := New(cmds, &fakeRecorder{}, Config{
		UnattendedEnabled: true,
		UnattendedSwitch:  func() (bool, bool) { return false, false }, // 読めなかった
	})

	res, err := g.Isolate(context.Background(), Request{
		AgentID: "a-1", Origin: OriginRule, Reason: "test",
	})
	if err != nil {
		t.Fatalf("Isolate: %v", err)
	}
	if res.Outcome == OutcomeDisabled {
		t.Errorf("Outcome = %v —— 読めないことで保護を止めないこと", res.Outcome)
	}
	if len(cmds.isolated) != 1 {
		t.Errorf("送った隔離コマンド = %d, want 1", len(cmds.isolated))
	}
}

// スイッチを渡していない構成（既存の呼び出し）は、これまでどおり動くこと。
func TestWithoutASwitchNothingChanges(t *testing.T) {
	cmds := &fakeSender{}
	g := New(cmds, &fakeRecorder{}, Config{UnattendedEnabled: true})

	res, _ := g.Isolate(context.Background(), Request{
		AgentID: "a-1", Origin: OriginRule, Reason: "test",
	})
	if res.Outcome == OutcomeDisabled {
		t.Errorf("Outcome = %v —— スイッチ未設定で止めないこと", res.Outcome)
	}
}

// ─── 読み出しの束ね（NewCachedSwitch） ──────────────────────

// ★ttl の中は読み直さないこと。隔離の判断の経路に DB を挟まない。
func TestTheSwitchIsReadAtMostOncePerTTL(t *testing.T) {
	r := &fakeSwitchReader{enabled: false, known: true}
	sw := NewCachedSwitch(r, time.Hour)

	for i := 0; i < 5; i++ {
		if enabled, known := sw(); enabled || !known {
			t.Fatalf("%d 回目: (%v, %v), want (false, true)", i, enabled, known)
		}
	}
	if r.calls != 1 {
		t.Errorf("読み出し = %d 回, want 1（ttl の中は束ねること）", r.calls)
	}
}

// ★★読めなかったときは、前に読めた値を保つこと。「読めない」を「off」に
// しないだけでなく、**一度読めた「入」を捨てて不明に戻さない**。
func TestAFailedReadKeepsTheLastKnownAnswer(t *testing.T) {
	r := &fakeSwitchReader{enabled: false, known: true}
	sw := NewCachedSwitch(r, time.Nanosecond) // すぐ期限切れにする

	if enabled, known := sw(); enabled || !known {
		t.Fatalf("1 回目 = (%v, %v), want (false, true)", enabled, known)
	}
	r.err = true
	time.Sleep(2 * time.Nanosecond)
	enabled, known := sw()
	if known != true || enabled != false {
		t.Errorf("読めなかったあと = (%v, %v), want (false, true)（前に読めた値を保つ）",
			enabled, known)
	}
}

// 一度も読めていなければ「不明」を返すこと（配備の既定に委ねる）。
func TestNeverReadMeansUnknown(t *testing.T) {
	sw := NewCachedSwitch(&fakeSwitchReader{err: true}, time.Hour)
	if enabled, known := sw(); known {
		t.Errorf("= (%v, %v), want known=false", enabled, known)
	}
}

// nil の reader では nil を返すこと（Config に入れても既定のまま）。
func TestANilReaderGivesNoSwitch(t *testing.T) {
	if NewCachedSwitch(nil, time.Hour) != nil {
		t.Error("nil の reader で func を返しています")
	}
}
