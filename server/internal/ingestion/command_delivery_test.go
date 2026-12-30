package ingestion

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
)

// 見直し B11: stream.Send の失敗で、コマンドが消えないこと。
//
// 以前はメモリのキューを Dequeue で空にしてから送っていたので、Send が
// 失敗すると、その 1 件と後ろの全部が黙って消えた。いまは失敗した 1 件から
// 後ろを送り箱へ戻し（Release）、次のストリームが積まれた順に送る。
func TestSendFailureKeepsTheCommandAndWhatFollows(t *testing.T) {
	const agent = "11111111-2222-3333-4444-555555555555"
	q := NewInMemoryCommandDispatcher()
	for _, id := range []string{"c1", "c2", "c3"} {
		if err := q.Enqueue(agent, killCmd(id)); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{commander: q}

	// 1 本目のストリーム: 2 件目の Send で切れる。
	var sent []string
	brokenAt := 1
	err := s.deliverCommands(context.Background(), func(c *v1.ServerCommand) error {
		if len(sent) == brokenAt {
			return errors.New("transport is closing")
		}
		sent = append(sent, c.GetCommandId())
		return nil
	}, agent)
	if err == nil {
		t.Fatal("Send が失敗したのに error を返しません（ストリームを閉じられません）")
	}
	if len(sent) != 1 || sent[0] != "c1" {
		t.Fatalf("1 本目で送れたもの = %v、want [c1]", sent)
	}

	// 2 本目のストリーム（再接続）: 失敗した c2 と、その後ろの c3 が順に届く。
	sent = nil
	q2 := q // 同じ置き場（DB の場合は再起動後の別のプロセスでも同じ表）
	s2 := &Server{commander: q2}
	if !q2.Due(agent) {
		t.Fatal("戻した分があるのに Due が false です（次の tick で送りに行きません）")
	}
	if err := s2.deliverCommands(context.Background(), func(c *v1.ServerCommand) error {
		sent = append(sent, c.GetCommandId())
		return nil
	}, agent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || sent[0] != "c2" || sent[1] != "c3" {
		t.Fatalf("再接続で届いたもの = %v、want [c2 c3]（失敗した 1 件と後ろが消えています）", sent)
	}

	// 送れたものは、もう送らない。
	sent = nil
	if err := s2.deliverCommands(context.Background(), func(c *v1.ServerCommand) error {
		sent = append(sent, c.GetCommandId())
		return nil
	}, agent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 0 {
		t.Fatalf("送れたコマンドをもう一度送りました: %v（kill_process なら再利用された PID を撃ちます）", sent)
	}
}

// 変換できないコマンドは送らずに Discard する（Release して永久に回さない）。
func TestUnconvertibleCommandIsDiscardedNotRequeued(t *testing.T) {
	const agent = "11111111-2222-3333-4444-555555555555"
	q := &recordingQueue{claim: []*Command{{ID: "bad", Type: "no_such_type"}, killCmd("ok")}}
	s := &Server{commander: q}
	var sent []string
	if err := s.deliverCommands(context.Background(), func(c *v1.ServerCommand) error {
		sent = append(sent, c.GetCommandId())
		return nil
	}, agent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0] != "ok" {
		t.Fatalf("送れたもの = %v、want [ok]", sent)
	}
	if len(q.discarded) != 1 || q.discarded[0] != "bad" || len(q.released) != 0 {
		t.Fatalf("discarded=%v released=%v、want discarded=[bad] released=[]", q.discarded, q.released)
	}
	if len(q.sent) != 1 || q.sent[0] != "ok" {
		t.Fatalf("Sent に記録されたもの = %v、want [ok]", q.sent)
	}
}

// 送り箱が読めないだけならストリームは閉じない（次の tick で読み直す）。
func TestClaimErrorDoesNotCloseTheStream(t *testing.T) {
	s := &Server{commander: &recordingQueue{claimErr: errors.New("db down")}}
	if err := s.deliverCommands(context.Background(), func(*v1.ServerCommand) error {
		t.Fatal("読めていないのに送りました")
		return nil
	}, "a"); err != nil {
		t.Fatalf("送り箱が読めないだけでストリームを閉じました: %v", err)
	}
}

// 端末の ACK は送り箱にも届く（記録の行を持たない自動対応の経路でも）。
func TestAcksReachTheOutboxEvenWithoutAPool(t *testing.T) {
	q := &recordingQueue{}
	s := &Server{commander: q} // pool なし: response_actions には書けない
	s.applyCommandAcks(context.Background(), "a", []*v1.CommandAck{{CommandId: "k1"}, {CommandId: "k2"}})
	if len(q.acked) != 2 || q.acked[0] != "k1" || q.acked[1] != "k2" {
		t.Fatalf("送り箱に届いた ACK = %v、want [k1 k2]", q.acked)
	}
}

// 種別ごとの寿命。kill_process は短く（PID の再利用）、知らせは長く。
func TestCommandTTLByType(t *testing.T) {
	cases := map[string]time.Duration{
		"isolate":         DefaultCommandTTL,
		"kill_process":    killProcessTTL,
		"apply_policy":    stateNoticeTTL,
		"rules_available": stateNoticeTTL,
		"cert_renew":      stateNoticeTTL,
		"forensics_job":   forensicsJobTTL,
	}
	for typ, want := range cases {
		if got := commandTTL(typ, DefaultCommandTTL); got != want {
			t.Errorf("commandTTL(%s) = %v、want %v", typ, got, want)
		}
	}
	// 応答操作の寿命を縮めたら、kill_process もそれより長くしない。
	if got := commandTTL("kill_process", time.Minute); got != time.Minute {
		t.Errorf("commandTTL(kill_process, 1m) = %v、want 1m", got)
	}
}

func killCmd(id string) *Command {
	payload, _ := json.Marshal(map[string]any{"pid": 42, "reason": "r"})
	return &Command{ID: id, Type: "kill_process", Payload: payload, IssuedAt: time.Now()}
}

// recordingQueue は deliverCommands が送り箱に何を言ったかを覚える。
type recordingQueue struct {
	claim                            []*Command
	claimErr                         error
	lost                             map[string]bool
	sent, released, discarded, acked []string
}

func (r *recordingQueue) Due(string) bool { return true }
func (r *recordingQueue) Claim(context.Context, string) ([]*Command, error) {
	return r.claim, r.claimErr
}
func (r *recordingQueue) Hold(_ context.Context, _ string, c *Command) (bool, error) {
	if r.lost != nil && r.lost[c.ID] {
		return false, nil
	}
	return true, nil
}
func (r *recordingQueue) Sent(_ context.Context, _ string, c *Command) error {
	r.sent = append(r.sent, c.ID)
	return nil
}
func (r *recordingQueue) Release(_ context.Context, _ string, cs []*Command) {
	for _, c := range cs {
		r.released = append(r.released, c.ID)
	}
}
func (r *recordingQueue) Discard(_ context.Context, _ string, c *Command, _ string) {
	r.discarded = append(r.discarded, c.ID)
}
func (r *recordingQueue) Acked(_ context.Context, _ string, id string) {
	r.acked = append(r.acked, id)
}

// 送る直前に借りが切れていたら、その 1 件と後ろは送らない（別の者が借り直し得る）。
// 戻しもしない —— 借り直した者の借りを外してしまう（Codex の指摘）。
func TestLostLeaseStopsTheBatchWithoutSending(t *testing.T) {
	q := &recordingQueue{
		claim: []*Command{killCmd("l1"), killCmd("l2"), killCmd("l3")},
		lost:  map[string]bool{"l2": true},
	}
	s := &Server{commander: q}
	var sent []string
	if err := s.deliverCommands(context.Background(), func(c *v1.ServerCommand) error {
		sent = append(sent, c.GetCommandId())
		return nil
	}, "a"); err != nil {
		t.Fatalf("借りが切れただけでストリームを閉じました: %v", err)
	}
	if len(sent) != 1 || sent[0] != "l1" {
		t.Fatalf("送ったもの = %v、want [l1]（借りの切れた行を送ると二重に届きます）", sent)
	}
	if len(q.released) != 0 {
		t.Fatalf("借りの切れた行を戻しました: %v", q.released)
	}
}
