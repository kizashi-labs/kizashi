//go:build windows

package windows

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/edr-platform/agent/internal/killattr"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
	"github.com/edr-platform/agent/internal/tamper"
)

// terminate_audit_etw.go — 誰がプロセスを TerminateProcess したかを記録する。
//
// 2026-09-24、WIN-ENDPOINT-01 でウォッチドッグが約 6 秒周期で外から殺されては
// 起き直す嵐を観測した。watchdog.log は終了を記録できず（TerminateProcess は
// 後始末の機会を与えない）、SCM は 7031「予期せず終了」、Sysmon の
// プロセス終了 (EID 5) も**終了させた側を持たない**。誰が撃ったかを残す手段が
// 端末に無かった。
//
// Microsoft-Windows-Kernel-Audit-API-Calls は、あるプロセスが**別の**プロセスを
// 終了させる呼び出しを監査イベントとして出す。イベントヘッダの PID が
// 呼び出し側（殺した側）、ペイロードの TargetProcessId が殺された側である。
// ここではそれを killattr に書くだけで、読むのは死に気づく側（wdrevive）。
//
// ★ **既定では動かさない（EDR_AGENT_KILL_AUDIT=1 で有効）。**
// このプロバイダは OpenProcess/OpenThread の監査（ID 5/6）も同じセッションに
// 出し、etw パッケージにはイベント ID で絞る口が無い。量を実機で測っていない
// ものを全端末で既定 ON にはしない。調査中の端末でだけ有効にする。
// 実機で量を測り、TargetProcessId の綴りを確かめてから既定 ON を検討する。

const (
	killAuditSessionName = "EDR-Agent-KillAudit"
	// kernelAuditAPICallsGUID は Microsoft-Windows-Kernel-Audit-API-Calls。
	kernelAuditAPICallsGUID = "{e02a841c-75a3-4fa7-afc8-ae09cf9b7f23}"
	// etwAuditTerminateProcessID は別プロセスの終了（PsTerminateProcess の監査）。
	etwAuditTerminateProcessID = 2

	// KillAuditEnv が 1/true/yes/on のときだけセンサを動かす。
	KillAuditEnv = "EDR_AGENT_KILL_AUDIT"
)

// KillAuditEnabled reports whether the terminate-audit sensor is opted in.
func KillAuditEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(KillAuditEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ETWKillAuditCollector records cross-process TerminateProcess calls into
// killattr.
type ETWKillAuditCollector struct {
	cancel      context.CancelFunc
	watchdogPID uint32
	etwSession  *etw.RealTimeSession
	etwConsumer *etw.Consumer
}

// NewETWKillAuditCollector returns the collector. It does nothing until Start.
func NewETWKillAuditCollector() *ETWKillAuditCollector {
	return &ETWKillAuditCollector{}
}

// Start begins auditing when opted in. It returns nil when the sensor is not
// opted in, and the error when it was asked for but could not start — the
// caller logs it; a diagnostic sensor must never stop the agent.
func (c *ETWKillAuditCollector) Start(ctx context.Context) error {
	if !KillAuditEnabled() {
		return nil
	}
	if pid := tamper.WatchdogPIDFromEnv(); pid > 0 {
		c.watchdogPID = uint32(pid)
	}
	ctx, c.cancel = context.WithCancel(ctx)
	cons, err := c.establishETW(ctx)
	if err != nil {
		c.cancel()
		// ハートビートのセンサ一覧には載せない（診断用で、表示側に項目が無い）。
		// 開始できなかったことは呼び出し側がログに出す。
		return fmt.Errorf("プロセス終了の監査を開始できません: %w", err)
	}
	goSuperviseETWSession(ctx, killAuditSessionName, cons, c.establishETW, c.teardownETW)
	killattr.SetActive(true)
	slog.Info("[kill-audit] プロセス終了の監査を開始しました (Microsoft-Windows-Kernel-Audit-API-Calls)",
		"watchdog_pid", c.watchdogPID)
	return nil
}

// Stop ends auditing.
func (c *ETWKillAuditCollector) Stop() {
	killattr.SetActive(false)
	if c.cancel != nil {
		c.cancel()
	}
}

func (c *ETWKillAuditCollector) establishETW(ctx context.Context) (*etw.Consumer, error) {
	prov, err := etw.ParseProvider(kernelAuditAPICallsGUID)
	if err != nil {
		return nil, fmt.Errorf("resolve kernel-audit-api-calls provider: %w", err)
	}
	prov.EnableLevel = 0xFF

	session := etw.NewRealTimeSession(killAuditSessionName)
	if err := session.EnableProvider(prov); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("enable provider: %w", err)
	}

	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	consumer.EventCallback = func(e *etw.Event) error {
		c.handleETWEvent(e)
		return nil
	}
	if err := consumer.Start(); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("start consumer: %w", err)
	}

	c.etwSession = session
	c.etwConsumer = consumer
	return consumer, nil
}

func (c *ETWKillAuditCollector) teardownETW() {
	consumer, session := c.etwConsumer, c.etwSession
	c.etwSession, c.etwConsumer = nil, nil
	if consumer != nil {
		_ = consumer.Stop()
	}
	if session != nil {
		_ = session.Stop()
	}
}

func (c *ETWKillAuditCollector) handleETWEvent(e *etw.Event) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("[kill-audit] 処理でパニックを回復しました", "panic", r)
		}
	}()
	if e.System.EventID != etwAuditTerminateProcessID {
		return
	}
	target, ok := auditTargetPID(e.EventData)
	if !ok {
		return
	}
	caller := e.System.Execution.ProcessID
	if caller == 0 || caller == target {
		return
	}

	// **殺された側の名前は引かない。** 配送は最大 1 秒遅れるので、その頃には
	// もう居ない。殺した側は生きていることが多いが、taskkill.exe のような
	// 短命な呼び出し元は既に消えていて "" になる。PID は必ず残る。
	k := killattr.Killer{PID: caller, Image: pidToName(caller), At: e.System.TimeCreated.SystemTime}
	killattr.Record(target, k)

	if c.watchdogPID != 0 && target == c.watchdogPID {
		// ReturnCode（呼び出しの成否）は解釈せずそのまま残す。綴りも値の形も
		// 実機で確かめていないので、ここで成否を判定すると誤った判定を黙って
		// 積むことになる。
		rc, _ := e.GetPropertyString("ReturnCode")
		slog.Warn("[kill-audit] 監督ウォッチドッグを終了させようとしたプロセスを観測しました",
			"watchdog_pid", target, "killer_pid", caller, "killer_image", k.Image,
			"killer_name", filepath.Base(k.Image), "return_code", rc)
	}
}

// auditTargetPID reads the terminated process's PID from the event payload.
//
// 綴りを実機で確かめていないので、近い綴りも受ける（TDH のプロパティ名は
// マニフェスト依存）。読めなければ記録しない —— 推測で PID を作らない。
//
// ★ **終了の成否（ReturnCode）では絞らない。** 失敗した試みも「誰かが
// 監督者を撃とうとした」記録であり、wdrevive が引くのは実際に死んだ後だけ
// なので、成功した撃ち手の記録が後から来ればそれで上書きされる。
func auditTargetPID(data map[string]string) (uint32, bool) {
	for _, key := range []string{"TargetProcessId", "TargetProcessID", "TargetPid"} {
		if s, ok := data[key]; ok {
			if v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32); err == nil && v != 0 {
				return uint32(v), true
			}
			return 0, false // 欄はあるが PID として読めない
		}
	}
	return 0, false
}
