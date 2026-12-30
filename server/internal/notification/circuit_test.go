package notification

import (
	"context"
	"errors"
	"testing"
	"time"
)

// flakySender は指定した回数まで失敗し、そのあと成功する送信先。
// 呼ばれた回数を数えるので「送ろうとしたか」を判定できる。
type flakySender struct {
	calls     int
	failUntil int // これ以下の呼び出し回数は失敗する
}

func (f *flakySender) Send(_ context.Context, _ *AlertNotification) error {
	f.calls++
	if f.calls <= f.failUntil {
		return errors.New("535 authentication failed")
	}
	return nil
}

func (f *flakySender) Type() string { return "email" }

// newCircuitDispatcher は遮断器の検査用に、時計を差し替えた Dispatcher を作る。
// senders を直接差し込むのは、newSender を通すと本物の SMTP/webhook 設定が
// 要るため。ここで測りたいのは遮断の判断だけである。
func newCircuitDispatcher(s Sender, now func() time.Time) *Dispatcher {
	d := NewDispatcher("http://localhost")
	d.now = now
	d.channels = []ChannelConfig{{ID: "ch1", Name: "TEST-Mail", Type: ChannelEmail, Enabled: true, MinSeverity: 1}}
	d.senders = map[string]Sender{"ch1": s}
	return d
}

func notifyOnce(d *Dispatcher) NotifyResult {
	return d.Notify(context.Background(), &AlertNotification{
		AlertID: "a1", Title: "t", Severity: 9, CreatedAt: time.Now(),
	})
}

// TestChannelStopsAfterConsecutiveFailures は、失敗し続けるチャンネルへの
// 送信が自動的に止まることを要求する。
//
// 2026-09-03 に検証環境で起きたこと: メール通知の資格情報が誤ったまま有効に
// なっていて、経路が通った瞬間から約 2 分おきに認証を試み続けた。
//
//	535 authentication failed ×14 → 相手が完全に無応答（i/o timeout）
//
// 同じホストから smtp.gmail.com:587 には繋がり DNS も正常だったので、
// **拒否ではなく無応答**＝送信元 IP がブロックされた形である。
// **設定を間違えた通知チャンネルが、利用者自身のメールサーバから自分の IP を
// 締め出した。** 再試行に上限が無いこと自体が欠陥だった。
func TestChannelStopsAfterConsecutiveFailures(t *testing.T) {
	s := &flakySender{failUntil: 1000} // ずっと失敗する
	clock := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	d := newCircuitDispatcher(s, func() time.Time { return clock })

	// アラートが 20 件来たとして、20 回とも送ろうとしてはいけない。
	var last NotifyResult
	for i := 0; i < 20; i++ {
		last = notifyOnce(d)
		clock = clock.Add(2 * time.Second) // 冷却より十分短い間隔
	}

	if s.calls > openAfterFailures {
		t.Errorf("失敗し続ける送信先に %d 回送信を試みました（上限 %d）。"+
			"再試行に歯止めが無いと、相手側に送信元 IP をブロックされます"+
			"（実際に起きた）", s.calls, openAfterFailures)
	}
	if last.Skipped == 0 {
		t.Error("遮断中のチャンネルが Skipped に数えられていません。" +
			"Eligible==0 の意味が「設定が無い」なのか「全部が遮断中」なのかで、" +
			"運用者のすべきことは正反対です")
	}
}

// TestChannelRecoversAfterCooldown は、遮断が永久ではないことを要求する。
//
// 一時的な障害（相手の再起動・瞬断）で通知を永久に失うほうが、無駄な再試行
// より高くつく。冷却が明けたら 1 回試し、通れば元に戻る。
func TestChannelRecoversAfterCooldown(t *testing.T) {
	s := &flakySender{failUntil: openAfterFailures} // 遮断されるまで失敗し、以後は成功
	clock := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	d := newCircuitDispatcher(s, func() time.Time { return clock })

	for i := 0; i < openAfterFailures; i++ {
		notifyOnce(d)
		clock = clock.Add(time.Second)
	}
	if got := notifyOnce(d); got.Skipped != 1 {
		t.Fatalf("遮断されていません (Skipped=%d)", got.Skipped)
	}

	// 冷却が明ける。
	clock = clock.Add(initialOpenCooldown + time.Second)
	got := notifyOnce(d)
	if got.Sent != 1 {
		t.Errorf("冷却後に再開していません (Sent=%d, Skipped=%d)。"+
			"相手が復帰しても戻らないなら、通知を永久に失います", got.Sent, got.Skipped)
	}

	// 元に戻ったので、以後は普通に送れる。
	clock = clock.Add(time.Second)
	if got := notifyOnce(d); got.Sent != 1 {
		t.Errorf("復帰後に送れていません (Sent=%d)", got.Sent)
	}
}

// TestSuccessResetsFailureCount は、間に成功が挟まれば数え直すことを要求する。
// たまに落ちる相手を、累積回数だけで遮断してはいけない。
func TestSuccessResetsFailureCount(t *testing.T) {
	s := &alternatingSender{}
	clock := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	d := newCircuitDispatcher(s, func() time.Time { return clock })

	for i := 0; i < 20; i++ {
		notifyOnce(d)
		clock = clock.Add(time.Second)
	}

	if s.calls != 20 {
		t.Errorf("送信試行 = %d、期待 20。成功と失敗が交互に来る相手を"+
			"遮断してはいけません（連続失敗が閾値に達していません）", s.calls)
	}
}

// alternatingSender は成功と失敗を交互に返す。
type alternatingSender struct{ calls int }

func (a *alternatingSender) Send(_ context.Context, _ *AlertNotification) error {
	a.calls++
	if a.calls%2 == 0 {
		return errors.New("一時的な失敗")
	}
	return nil
}
func (a *alternatingSender) Type() string { return "email" }

// TestLoadChannelsClearsCircuit は、設定を直したら遮断が解けることを要求する。
// 運用者が手を入れたのなら、過去の失敗を根拠に止め続ける理由が無い。
func TestLoadChannelsClearsCircuit(t *testing.T) {
	s := &flakySender{failUntil: 1000}
	clock := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	d := newCircuitDispatcher(s, func() time.Time { return clock })

	for i := 0; i < openAfterFailures+2; i++ {
		notifyOnce(d)
		clock = clock.Add(time.Second)
	}
	if got := notifyOnce(d); got.Skipped != 1 {
		t.Fatalf("遮断されていません (Skipped=%d)", got.Skipped)
	}

	// 設定を入れ直す（運用者が直した相当）。senders は作り直されるので
	// ここでは遮断状態が消えていることだけを見る。
	d.LoadChannels([]ChannelConfig{{
		ID: "ch1", Name: "TEST-Mail", Type: ChannelSlack,
		Config: map[string]string{"webhook_url": "https://hooks.slack.com/test"}, Enabled: true,
	}})

	d.mu.Lock()
	n := len(d.circuits)
	d.mu.Unlock()
	if n != 0 {
		t.Errorf("設定を入れ直しても遮断状態が %d 件残っています。"+
			"直したのに送信が再開しないと、運用者は原因を追えません", n)
	}
}
