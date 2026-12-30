package remediation

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/isolation"
	"github.com/edr-platform/server/internal/notification"
	"github.com/nats-io/nats.go"
)

// 観察モード（REMEDIATION_OBSERVE_RULES、台帳 P5-48）の試験。
//
// 確かめるのは「当たったことは記録し、端末へは何も送らない」こと。検疫（rem-003）には
// Gatekeeper もドライランも無いので、**NATS へ commands.<id>.quarantine_file を 1 通でも
// 出せば端末のファイルが動く。** だから偽の isolator や通知だけでなく、NATS の口そのもの
// （PUB の行）を数える。

// pubRecorder は NATS のプロトコルを最小限だけ話す偽のサーバ。届いた PUB の subject を控える。
type pubRecorder struct {
	ln   net.Listener
	mu   sync.Mutex
	subs []string
}

func newPubRecorder(t *testing.T) *pubRecorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	r := &pubRecorder{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return r
}

func (r *pubRecorder) serve(c net.Conn) {
	defer c.Close()
	_, _ = c.Write([]byte(`INFO {"server_id":"rec","version":"2.10.0","proto":1,"max_payload":1048576}` + "\r\n"))
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch strings.ToUpper(f[0]) {
		case "PING":
			_, _ = c.Write([]byte("PONG\r\n"))
		case "PUB", "HPUB":
			r.mu.Lock()
			r.subs = append(r.subs, f[1])
			r.mu.Unlock()
			// 本文の 1 行を読み捨てる。
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
		}
	}
}

func (r *pubRecorder) published() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.subs...)
}

func (r *pubRecorder) connect(t *testing.T) *nats.Conn {
	t.Helper()
	nc, err := nats.Connect("nats://"+r.ln.Addr().String(), nats.Timeout(3*time.Second))
	if err != nil {
		t.Fatalf("nats connect: %v", err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// observeEngine は組み込みの rem-002・rem-003 を載せ、本物の Gatekeeper（送出口だけを
// 数える）・偽の通知・偽の NATS サーバに繋いだエンジンを返す。
func observeEngine(t *testing.T) (*Engine, *countingCommander, *fakeNotifier, *pubRecorder, *nats.Conn) {
	t.Helper()
	rec := newPubRecorder(t)
	nc := rec.connect(t)
	cmd := &countingCommander{}
	gk := isolation.New(cmd, nil, isolation.Config{
		UnattendedEnabled: true,
		HostnameResolver:  func(_ context.Context, agentID string) string { return "host-" + agentID },
	})
	notif := &fakeNotifier{channels: 1, res: notification.NotifyResult{Eligible: 1, Sent: 1}}
	e := NewEngine(nil, nc)
	e.SetIsolator(gk)
	e.SetNotifier(notif)
	LoadBuiltins(e)
	return e, cmd, notif, rec, nc
}

// 当たる警報を 2 本流す: ランサムウェア（rem-002）と、ハッシュの IOC（rem-003）。
func fireRansomwareAndHashIOC(e *Engine) []ExecutionLog {
	ctx := context.Background()
	var logs []ExecutionLog
	logs = append(logs, e.TriggerOnAlertWithTarget(ctx, "alert-r", "agent-1", "host-agent-1", 8,
		[]string{"attack.impact", "attack.t1486"}, AlertTarget{})...)
	logs = append(logs, e.TriggerOnAlertWithTarget(ctx, "alert-h", "agent-2", "host-agent-2", 8,
		[]string{"ioc", "hash"}, AlertTarget{FilePath: `C:\Users\x\evil.exe`})...)
	return logs
}

// ★観察モードでは、当たったことを記録し、端末へは何も送らない。
func TestObserveModeRecordsMatchesAndSendsNothing(t *testing.T) {
	e, cmd, notif, rec, nc := observeEngine(t)
	if unknown := e.SetObserveRules([]string{"rem-002-ransomware-response", "rem-003-malware-quarantine"}); len(unknown) != 0 {
		t.Fatalf("組み込みの ID が見つかりません: %v", unknown)
	}

	logs := fireRansomwareAndHashIOC(e)
	if err := nc.Flush(); err != nil { // 出した PUB がすべてサーバへ届いてから数える
		t.Fatal(err)
	}

	byRule := map[string]ExecutionLog{}
	for _, l := range logs {
		byRule[l.RuleID] = l
	}
	for _, id := range []string{"rem-002-ransomware-response", "rem-003-malware-quarantine"} {
		l, ok := byRule[id]
		if !ok {
			t.Fatalf("%s が当たったことが記録されていません（観察モードは無効の規則も照合する）: %+v", id, logs)
		}
		if l.Status != ObservedStatus {
			t.Errorf("%s の status = %q, want %q", id, l.Status, ObservedStatus)
		}
		for _, a := range l.Actions {
			if a.Success || a.Suppressed || !strings.HasPrefix(a.Message, observePrefix) {
				t.Errorf("%s の %s が観察の記録になっていません: %+v", id, a.ActionType, a)
			}
		}
	}
	// 本動作なら送ったはずの対象が読めること（集計で使う）。
	if msg := byRule["rem-003-malware-quarantine"].Actions[0].Message; !strings.Contains(msg, `C:\Users\x\evil.exe`) {
		t.Errorf("検疫するはずだったパスが記録にありません: %s", msg)
	}

	if n := cmd.count(); n != 0 {
		t.Errorf("観察モードなのに隔離を %d 回送りました", n)
	}
	if len(notif.got) != 0 {
		t.Errorf("観察モードなのに通知を %d 件送りました", len(notif.got))
	}
	if pubs := rec.published(); len(pubs) != 0 {
		t.Errorf("観察モードなのに NATS へ出しました: %v", pubs)
	}
}

// 対照: 同じ組み立てで観察を外し、規則を有効にすると、同じ警報で端末へ送る。
// これが通らなければ、上の試験の「0 件」は送る口が繋がっていないだけかもしれない。
func TestObserveModeControlEnabledRulesDoSend(t *testing.T) {
	e, cmd, _, rec, nc := observeEngine(t)
	for _, id := range []string{"rem-002-ransomware-response", "rem-003-malware-quarantine"} {
		if _, err := e.EnableRule(context.Background(), id, true); err != ErrBuiltinNotPersisted {
			t.Fatalf("EnableRule(%s): %v", id, err)
		}
	}

	fireRansomwareAndHashIOC(e)
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}

	if n := cmd.count(); n != 1 {
		t.Errorf("有効な rem-002 の隔離は 1 回送るはず: %d", n)
	}
	found := false
	for _, s := range rec.published() {
		if s == "commands.agent-2.quarantine_file" {
			found = true
		}
	}
	if !found {
		t.Errorf("有効な rem-003 は検疫を送るはず: %v", rec.published())
	}
}

// 観察は有効より強い。画面で有効にしても観察のまま（送らない）。
func TestObserveWinsOverEnabled(t *testing.T) {
	e, cmd, _, rec, nc := observeEngine(t)
	e.SetObserveRules([]string{"rem-003-malware-quarantine"})
	if _, err := e.EnableRule(context.Background(), "rem-003-malware-quarantine", true); err != ErrBuiltinNotPersisted {
		t.Fatal(err)
	}
	logs := e.TriggerOnAlertWithTarget(context.Background(), "alert-h", "agent-2", "host-agent-2", 8,
		[]string{"ioc", "hash"}, AlertTarget{FilePath: "/tmp/evil"})
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 || logs[0].Status != ObservedStatus {
		t.Fatalf("観察のままのはず: %+v", logs)
	}
	if len(rec.published()) != 0 || cmd.count() != 0 {
		t.Errorf("観察中に送りました: nats=%v isolate=%d", rec.published(), cmd.count())
	}
}

// 観察も本動作と同じく冷却を通る（1 週間の件数が、有効にしたときに動く回数と同じ意味になる）。
// 除外も同じ。
func TestObserveModeHonoursCooldownAndExclusions(t *testing.T) {
	e, _, _, _, _ := observeEngine(t)
	e.SetObserveRules([]string{"rem-003-malware-quarantine"})
	fire := func(agent, host string) int {
		return len(e.TriggerOnAlertWithTarget(context.Background(), "a", agent, host, 8,
			[]string{"ioc", "hash"}, AlertTarget{FilePath: "/tmp/evil"}))
	}
	if n := fire("agent-1", "h1"); n != 1 {
		t.Fatalf("初回は記録するはず: %d", n)
	}
	if n := fire("agent-1", "h1"); n != 0 {
		t.Errorf("冷却中は記録しないはず（本動作でも動かない）: %d", n)
	}
	e.addExclusionInMemory(RemediationExclusion{HostnamePattern: "dc-*"})
	if n := fire("agent-dc", "dc-01"); n != 0 {
		t.Errorf("除外した端末は記録しないはず: %d", n)
	}
}

// 綴りの誤りは黙って無視しない。
func TestSetObserveRulesReportsUnknownIDs(t *testing.T) {
	e := NewEngine(nil, nil)
	LoadBuiltins(e)
	unknown := e.SetObserveRules(ParseObserveRules(" rem-003-malware-quarantine , rem-03-typo,,"))
	if len(unknown) != 1 || unknown[0] != "rem-03-typo" {
		t.Errorf("unknown = %v", unknown)
	}
	if !e.IsObserving("rem-003-malware-quarantine") || e.IsObserving("rem-002-ransomware-response") {
		t.Error("観察の指定が正しく入っていません")
	}
}
