package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/edr-platform/server/internal/ingestion"
	"github.com/google/uuid"
)

// 端末へ届くコマンドの ID が、api が payload に載せた command_id であること。
//
// 以前の中継は kill_process・quarantine_file・restore_file・unisolate・scan
// などで ID を `"nats-"+subject` に置き換えていた。端末はその ID で ACK を
// 返すので、記録の行（response_actions.id）と結び付かず、手動の操作は
// 必ず期限切れ、ロールバックは永久に未復元に見えていた（見直し A4）。
func TestRelayCarriesPayloadCommandID(t *testing.T) {
	const agent = "11111111-2222-3333-4444-555555555555"
	cases := []struct {
		typ     string
		payload map[string]any
	}{
		{"isolate", map[string]any{"reason": "r"}},
		{"unisolate", map[string]any{"reason": "r"}},
		{"kill_process", map[string]any{"pid": 42, "reason": "r"}},
		{"quarantine_file", map[string]any{"path": "/tmp/x"}},
		{"restore_file", map[string]any{"quarantine_id": "q-1", "restore_path": "/tmp/x"}},
		{"scan", map[string]any{"scan_type": "quick"}},
		{"cert_renew", map[string]any{"renewal_token": "t"}},
		{"live_response_start", map[string]any{"type": "live_response", "session_id": "s"}},
		{"apply_policy", map[string]any{"policy_id": "p"}},
		{"rules_available", map[string]any{"type": "rules_available", "rule_bundle_version": "v1"}},
	}
	for _, tc := range cases {
		t.Run(tc.typ, func(t *testing.T) {
			want := uuid.NewString()
			tc.payload["agent_id"] = agent
			tc.payload["command_id"] = want
			got := relayOne(t, agent, tc.typ, tc.payload)
			if got.ID != want {
				t.Fatalf("端末へのコマンドの ID = %q、payload の command_id は %q。"+
					"**ACK が記録の行に結び付きません**", got.ID, want)
			}
			if got.Type != tc.typ {
				t.Fatalf("種別 = %q、want %q", got.Type, tc.typ)
			}
		})
	}
}

// command_id が無い（記録を持たない自動対応の）コマンドでも、ID は 1 件ごとに
// 違うこと。件名から作ると、同じ端末への同じ種別が全部同じ ID になる。
func TestRelayMintsDistinctIDsWithoutCommandID(t *testing.T) {
	const agent = "11111111-2222-3333-4444-555555555555"
	for _, typ := range []string{"isolate", "kill_process", "quarantine_file", "restore_file", "unisolate", "scan"} {
		t.Run(typ, func(t *testing.T) {
			a := relayOne(t, agent, typ, map[string]any{"pid": 1, "path": "/x"})
			b := relayOne(t, agent, typ, map[string]any{"pid": 1, "path": "/x"})
			if a.ID == "" || a.ID == b.ID {
				t.Fatalf("ID が空か重複しています: %q / %q", a.ID, b.ID)
			}
			if _, err := uuid.Parse(a.ID); err != nil {
				t.Fatalf("ID %q が UUID ではありません（記録の行と照合できない形）", a.ID)
			}
		})
	}
}

// forensics_job は従来どおりジョブの ID を使う（ingestion は fj- の接頭辞で
// ジョブの結果と見分ける）。
func TestRelayForensicsJobKeepsJobID(t *testing.T) {
	const agent = "11111111-2222-3333-4444-555555555555"
	got := relayOne(t, agent, "forensics_job", map[string]any{
		"type": "forensics_job", "job_id": "fj-123", "command_id": uuid.NewString(),
	})
	if got.ID != "fj-123" {
		t.Fatalf("ID = %q、want fj-123", got.ID)
	}
}

func relayOne(t *testing.T, agent, typ string, payload map[string]any) *ingestion.Command {
	t.Helper()
	d := ingestion.NewInMemoryCommandDispatcher()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := relayNATSCommand(d, "commands."+agent+"."+typ, data, ""); err != nil {
		t.Fatalf("relay: %v", err)
	}
	cmds, err := d.Dequeue(agent)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != 1 {
		t.Fatalf("積まれたコマンドが %d 件（1 件のはず）", len(cmds))
	}
	return cmds[0]
}

// ─── 見直し B11: 中継の Ack は送り箱に書けた後だけ ─────────────────────

// failingEnqueuer は送り箱に書けない（DB が落ちている）形。
type failingEnqueuer struct{ err error }

func (f failingEnqueuer) Enqueue(string, *ingestion.Command) error { return f.err }

// recordingAcker は JetStream の通の閉じ方を覚える。
type recordingAcker struct{ acked, inProgress int }

func (r *recordingAcker) Ack(...nats.AckOpt) error        { r.acked++; return nil }
func (r *recordingAcker) InProgress(...nats.AckOpt) error { r.inProgress++; return nil }

// 送り箱に書けなかった通は Ack しない。
//
// 以前はメモリに積んだ直後に無条件で Ack していたので、ingestion が落ちると
// JetStream にもメモリにも残らず、コマンドが黙って消えた。
func TestRelayNaksWhenTheOutboxCannotBeWritten(t *testing.T) {
	const agent = "11111111-2222-3333-4444-555555555555"
	data, _ := json.Marshal(map[string]any{"pid": 7, "command_id": "11111111-0000-0000-0000-000000000001"})
	err := relayNATSCommand(failingEnqueuer{err: errors.New("connection refused")},
		"commands."+agent+".kill_process", data, "")
	if err == nil {
		t.Fatal("送り箱に書けなかったのに nil を返しました（呼び手は Ack し、コマンドが消えます）")
	}
	// 停止中（wait が false）なら Ack せずに戻る。通は JetStream に残る。
	var a recordingAcker
	relayUntilWritten(&a, func() error { return err }, func(time.Duration) bool { return false })
	if a.acked != 0 {
		t.Fatalf("書けていない通を Ack しました（ack=%d）。再起動で消えます", a.acked)
	}
}

// 書けるまでその場で書き直し、書けてから 1 回だけ Ack する。Nak して後ろの通に
// 追い越させない（isolate の書き直しの間に unisolate が先に入らない）。
func TestRelayRetriesInPlaceUntilWritten(t *testing.T) {
	fails := 2
	calls := 0
	var waited []time.Duration
	var a recordingAcker
	relayUntilWritten(&a, func() error {
		calls++
		if calls <= fails {
			return errors.New("connection refused")
		}
		return nil
	}, func(d time.Duration) bool { waited = append(waited, d); return true })
	if calls != 3 || a.acked != 1 {
		t.Fatalf("calls=%d ack=%d、want calls=3 ack=1", calls, a.acked)
	}
	if a.inProgress != 2 || len(waited) != 2 {
		t.Fatalf("inProgress=%d waited=%v、want 2 回（AckWait を延ばさないと送り直され、後ろに並びます）", a.inProgress, waited)
	}
}

// 書けた通は Ack する。
func TestRelayAcksOnceWritten(t *testing.T) {
	const agent = "11111111-2222-3333-4444-555555555555"
	d := ingestion.NewInMemoryCommandDispatcher()
	data, _ := json.Marshal(map[string]any{"reason": "r"})
	var a recordingAcker
	relayUntilWritten(&a, func() error {
		return relayNATSCommand(d, "commands."+agent+".isolate", data, "")
	}, func(time.Duration) bool { t.Fatal("書けたのに待ちました"); return false })
	if a.acked != 1 {
		t.Fatalf("ack=%d、want 1", a.acked)
	}
}

// 何度書いても通らない通（送り箱が形で断った・種別の case が無い）は Ack する。
// Nak すると JetStream が永久に送り直し、後ろの通まで詰まらせる。
func TestRelayAcksWhatCanNeverBeWritten(t *testing.T) {
	const agent = "11111111-2222-3333-4444-555555555555"
	data, _ := json.Marshal(map[string]any{"reason": "r"})
	for name, tc := range map[string]struct {
		d       commandEnqueuer
		subject string
	}{
		"送り箱が断った":  {failingEnqueuer{err: fmt.Errorf("%w: 22P02", ingestion.ErrCommandRejected)}, "commands." + agent + ".isolate"},
		"case が無い": {ingestion.NewInMemoryCommandDispatcher(), "commands." + agent + ".no_such_type"},
		"件名が壊れている": {ingestion.NewInMemoryCommandDispatcher(), "commands.only-two"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := relayNATSCommand(tc.d, tc.subject, data, ""); err != nil {
				t.Fatalf("送り直しても通らない通に error を返しました（永久に Nak されます）: %v", err)
			}
		})
	}
}

// payload に command_id が無いとき、同じ JetStream の通からは同じ ID を作る。
// 送り直された通（Ack が届かなかった）が別の ID で 2 件積まれると、端末で
// 2 回実行される。
func TestRelayIDFromTheSameMessageIsStable(t *testing.T) {
	if got := relayCommandID("", "from-msg"); got != "from-msg" {
		t.Fatalf("relayCommandID = %q、want from-msg", got)
	}
	if got := relayCommandID("from-payload", "from-msg"); got != "from-payload" {
		t.Fatalf("payload の command_id が優先されません: %q", got)
	}
	const agent = "11111111-2222-3333-4444-555555555555"
	d := ingestion.NewInMemoryCommandDispatcher()
	data, _ := json.Marshal(map[string]any{"pid": 1})
	for i := 0; i < 2; i++ {
		if err := relayNATSCommand(d, "commands."+agent+".kill_process", data, "js-stable-id"); err != nil {
			t.Fatal(err)
		}
	}
	cmds, _ := d.Dequeue(agent)
	if len(cmds) != 2 || cmds[0].ID != "js-stable-id" || cmds[1].ID != "js-stable-id" {
		t.Fatalf("同じ通の ID が揃いません（送り箱の主キーが 2 件目を落とせない）: %+v", cmds)
	}
}
