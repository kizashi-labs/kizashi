package ingestion

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// InMemoryCommandDispatcher queues commands per-agent in memory.
//
// **本番では使わない。** 再起動で消え、Send の失敗の扱いも 1 プロセスの中だけ
// なので、cmd/ingestion は DBCommandQueue（agent_command_queue）を使う
// （見直し B11）。ここに残すのは試験と、送り箱の契約（CommandQueue）を
// DB 無しで確かめるため。
type InMemoryCommandDispatcher struct {
	mu     sync.Mutex
	queues map[string][]*Command // agentID → pending commands
}

func NewInMemoryCommandDispatcher() *InMemoryCommandDispatcher {
	return &InMemoryCommandDispatcher{
		queues: make(map[string][]*Command),
	}
}

// Enqueue adds a command to the agent's command queue.
func (d *InMemoryCommandDispatcher) Enqueue(agentID string, cmd *Command) error {
	if agentID == "" {
		return fmt.Errorf("agentID は必須です")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	d.queues[agentID] = append(d.queues[agentID], cmd)
	return nil
}

// Dequeue returns and removes all pending commands for an agent.
func (d *InMemoryCommandDispatcher) Dequeue(agentID string) ([]*Command, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	cmds := d.queues[agentID]
	if len(cmds) == 0 {
		return nil, nil
	}

	d.queues[agentID] = nil
	return cmds, nil
}

// Due は CommandQueue.Due（積まれている間は true）。
func (d *InMemoryCommandDispatcher) Due(agentID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.queues[agentID]) > 0
}

// Claim は CommandQueue.Claim。全部を取り出して借りた回数を数える。
func (d *InMemoryCommandDispatcher) Claim(_ context.Context, agentID string) ([]*Command, error) {
	cmds, err := d.Dequeue(agentID)
	for _, c := range cmds {
		c.Attempts++
	}
	return cmds, err
}

// Hold は CommandQueue.Hold（メモリでは取り出した時点で自分のもの）。
func (d *InMemoryCommandDispatcher) Hold(context.Context, string, *Command) (bool, error) {
	return true, nil
}

// Sent は CommandQueue.Sent（メモリでは記録するものが無い）。
func (d *InMemoryCommandDispatcher) Sent(context.Context, string, *Command) error { return nil }

// Release は CommandQueue.Release。送れなかった分を、後から積まれた分より前へ戻す。
func (d *InMemoryCommandDispatcher) Release(_ context.Context, agentID string, cmds []*Command) {
	if len(cmds) == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	back := make([]*Command, 0, len(cmds)+len(d.queues[agentID]))
	back = append(back, cmds...)
	d.queues[agentID] = append(back, d.queues[agentID]...)
}

// Discard は CommandQueue.Discard（取り出した時点で無いので何もしない）。
func (d *InMemoryCommandDispatcher) Discard(context.Context, string, *Command, string) {}

// Acked は CommandQueue.Acked（メモリでは記録するものが無い）。
func (d *InMemoryCommandDispatcher) Acked(context.Context, string, string) {}

var (
	_ CommandQueue    = (*InMemoryCommandDispatcher)(nil)
	_ CommandEnqueuer = (*InMemoryCommandDispatcher)(nil)
)

// EnqueueIsolate creates and enqueues an isolation command.
//
// commandID が空でなければ、それをコマンド ID として使う。API 側が採番した
// response_actions.id を渡すことで、エージェントの ack を監査記録に
// 対応付けられる。空なら従来どおり内部で採番する。
func (d *InMemoryCommandDispatcher) EnqueueIsolate(agentID, reason, alertID string, allowedIPs []string, commandID string) error {
	payload, _ := json.Marshal(map[string]interface{}{
		"reason":      reason,
		"alert_id":    alertID,
		"allowed_ips": allowedIPs,
	})
	if commandID == "" {
		commandID = generateCommandID()
	}
	return d.Enqueue(agentID, &Command{
		ID:       commandID,
		Type:     "isolate",
		Payload:  payload,
		IssuedAt: time.Now(),
	})
}

// EnqueueKillProcess creates and enqueues a process kill command.
func (d *InMemoryCommandDispatcher) EnqueueKillProcess(agentID string, pid uint32, reason string) error {
	payload, _ := json.Marshal(map[string]interface{}{
		"pid":    pid,
		"reason": reason,
	})
	return d.Enqueue(agentID, &Command{
		ID:       generateCommandID(),
		Type:     "kill_process",
		Payload:  payload,
		IssuedAt: time.Now(),
	})
}

// EnqueueQuarantine creates and enqueues a file quarantine command.
func (d *InMemoryCommandDispatcher) EnqueueQuarantine(agentID, path, alertID string) error {
	payload, _ := json.Marshal(map[string]interface{}{
		"path":     path,
		"alert_id": alertID,
	})
	return d.Enqueue(agentID, &Command{
		ID:       generateCommandID(),
		Type:     "quarantine_file",
		Payload:  payload,
		IssuedAt: time.Now(),
	})
}

// EnqueueCertRenew creates and enqueues a certificate renewal command.
// The renewal_token is a one-time secret the agent must include in its Enroll
// request (as "renew:<token>") so the server can verify it without the static
// enrollment token.
func (d *InMemoryCommandDispatcher) EnqueueCertRenew(agentID, renewalToken string) error {
	payload, _ := json.Marshal(map[string]interface{}{
		"type":          "cert_renew",
		"renewal_token": renewalToken,
	})
	return d.Enqueue(agentID, &Command{
		ID:       generateCommandID(),
		Type:     "cert_renew",
		Payload:  payload,
		IssuedAt: time.Now(),
	})
}

func generateCommandID() string {
	return fmt.Sprintf("cmd-%d", time.Now().UnixNano())
}
