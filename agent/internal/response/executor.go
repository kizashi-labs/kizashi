// Package response executes server commands on the endpoint.
package response

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/edr-platform/agent/internal/agentauth"
	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/selfguard"
)

const (
	ackMaxRetries    = 3
	ackRetryBaseWait = time.Second
)

// Executor processes commands received from the EDR server and
// executes the appropriate local response action.
type Executor struct {
	isolation  collector.IsolationManager
	processes  collector.ProcessManager
	quarantine collector.FileQuarantine
	agentID    string
	edrServer  string
	// grpcHost は gRPC の送り先のホスト（server.grpc_address）。server.url と
	// 別の名前のときだけ入る。隔離中もここへの経路を残す —— 残さないと、
	// 隔離した瞬間にイベントも解除の指示も届かなくなる（SetGRPCHost）。
	grpcHost string
	// Ack sends command acknowledgement back to the server
	ack AckSender

	// lastIsolate は直近に成功した隔離の条件。ルールが外部から消された場合に
	// 同じ条件で貼り直すために保持する。許可 IP を覚えていないと、再適用で
	// EDR サーバへの経路まで塞ぎかねない（コマンドチャネルを失う）。
	isoMu       sync.Mutex
	lastIsolate *IsolateCmd

	// 隔離していないときのドリフト確認を間引くための記録。
	// idleDriftInterval / now はテストから差し替える（実時間に依存させない）。
	lastIdleDriftCheck time.Time
	idleDriftInterval  time.Duration
	now                func() time.Time
}

// idleDriftInterval は「隔離していないとき」に実際のファイアウォールを
// 読み返す間隔の既定値。
//
// 2026-09-03 の実測（WIN-ENDPOINT-01）: 隔離していない端末で
// `netsh advfirewall firewall show rule name=all` が **きっかり 120 秒周期**で
// 走り続け、プラットフォーム自身の Sigma ルール
// "Firewall Configuration Discovery Via Netsh.EXE" が 1 日 240 件発火していた。
// 親プロセスは `C:\Program Files\EDR Agent\edr-agent.exe`——**EDR が自分の
// 動作を検知していた**。しかも 1 回の列挙は 626 ルールのホストで 14.1 秒かかる
// （isolate_wfp.go の実測コメント）ので、2 分ごとにその負荷を掛けていた。
//
// ドリフト確認そのものは消せない。`want == nil && actual` の枝は「隔離して
// いないのに隔離ルールが残っている」＝孤児ルールの検出で、これを見落とすと
// 端末がネットワークから切れたまま気づけない（検証環境で実際に起きた）。
//
// ただし急ぐ理由は隔離中かどうかで違う:
//
//   - 隔離中は、消えたルールを貼り直すまでの時間がそのまま「封じ込めの穴」
//     になる。既定の 2 分が要る。
//   - 隔離していないときに探しているのは孤児ルールで、これは何時間も居座る
//     たぐいの状態である。見つけても消さず警告するだけなので、2 分ごとに
//     読み返しても得るものが無い。
const defaultIdleDriftInterval = 15 * time.Minute

// AckSender sends command acknowledgements.
type AckSender interface {
	SendAck(ctx context.Context, commandID string, success bool, err string, result []byte) error
}

func NewExecutor(
	isolation collector.IsolationManager,
	processes collector.ProcessManager,
	quarantine collector.FileQuarantine,
	agentID, edrServer string,
	ack AckSender,
) *Executor {
	return &Executor{
		isolation:  isolation,
		processes:  processes,
		quarantine: quarantine,
		agentID:    agentID,
		edrServer:  edrServer,
		ack:        ack,
	}
}

// SetGRPCHost は gRPC の送り先のホスト（transport.GRPCHost）を渡す。server.url と
// 同じなら何も足さない。隔離の許可リストにだけ使い、ライブレスポンスの
// callback_url の照合には使わない（照合は server.url だけが相手）。
func (e *Executor) SetGRPCHost(host string) {
	e.grpcHost = host
}

// ─── Command Types ────────────────────────────────────────────

type IsolateCmd struct {
	CommandID  string
	Reason     string
	AlertID    string
	AllowedIPs []string
}

type UnisolateCmd struct {
	CommandID string
	Reason    string
}

type KillProcessCmd struct {
	CommandID   string
	PID         uint32
	ProcessName string
	Reason      string
}

type QuarantineFileCmd struct {
	CommandID string
	Path      string
	Reason    string
	AlertID   string
}

type RestoreFileCmd struct {
	CommandID    string
	QuarantineID string
	RestorePath  string
}

// cloudMetadataIP is the link-local metadata endpoint used by AWS, Azure and
// GCP alike. It is deliberately reachable from an isolated endpoint.
const cloudMetadataIP = "169.254.169.254"

// isolationAllowList returns the addresses that stay reachable while isolated:
// the caller's own list, the EDR server (so the command channel survives), and
// the cloud metadata endpoint.
//
// **メタデータ endpoint を塞ぐと、隔離を解く手段ごと塞がります。**
//
// クラウドの端末は、外から触る最後の手段が User Data / cloud-init です。
// あれは 169.254.169.254 から読むので、隔離がここをブロックすると
// **隔離した本人も含めて誰も入れなくなります。**
//
// 実際に起きました。2026-08-26、誤検知 (SAM Database Access の
// `TargetFilename|contains` が `config\systemprofile\` に一致していた) を
// 起点に Windows の検証端末が自動隔離され、通信が完全に途絶えました。
// サーバから unisolate を送っても届かず、User Data に復旧スクリプトを
// 仕込んでも `metadata_error` で読めず、**EBS を別インスタンスに付け替えて
// レジストリを直接編集する**しかありませんでした。規則はこう入っていました:
//
//	Action=Block|Dir=In|RA4=0.0.0.0-203.0.113.9|Name=EDR-ISOLATE-BLOCK-RANGE-0-IN
//
// 169.254.169.254 はこの範囲に含まれます。
//
// **これはトレードオフです。** 侵害された端末から IMDS が見えると、
// インスタンスロールの資格情報を取られる経路が残ります。それでも残すのは、
// 隔離が「復旧できない状態」を作る方が運用上重いからです —— 隔離は
// 一時的な封じ込めであって、端末を永久に捨てる操作ではありません。
// IMDSv2 (トークン必須) を有効にしていれば、この経路の危険は下がります。
func (e *Executor) isolationAllowList(extra []string) []string {
	// **`append(extra, …)` と書かないこと。** 呼び出し側のスライスに余裕が
	// あると、その裏の配列を書き換えてしまいます。隔離は再適用もあるので、
	// 元の AllowedIPs が回を追うごとに伸びる形は避けます。
	allowed := make([]string, 0, len(extra)+2)
	allowed = append(allowed, extra...)
	allowed = append(allowed, extractIP(e.edrServer))
	if e.grpcHost != "" && e.grpcHost != extractIP(e.edrServer) {
		allowed = append(allowed, e.grpcHost)
	}
	allowed = append(allowed, cloudMetadataIP)
	return allowed
}

// ─── Handlers ─────────────────────────────────────────────────

// Isolate executes network isolation of this endpoint.
func (e *Executor) Isolate(ctx context.Context, cmd IsolateCmd) {
	slog.Warn("⚠️  エンドポイント隔離を実行中",
		"reason", cmd.Reason,
		"alert_id", cmd.AlertID,
	)

	allowedIPs := e.isolationAllowList(cmd.AllowedIPs)
	err := e.isolation.Isolate(allowedIPs, nil)
	if err != nil {
		slog.Error("隔離に失敗しました", "error", err)
		e.ackError(ctx, cmd.CommandID, fmt.Sprintf("isolate failed: %s", err))
		return
	}

	// 終了コード 0 は「ルールが入った」ことを意味しない。適用したつもりで
	// 効いていない場合も、直後に別の何かが流した場合も、ここまでは成功に見える。
	// 実態を読み返してから成功と報告する。隔離は監査・報告の根拠になるので、
	// 確かめずに成功と言うほうが、失敗を報告するより有害になる。
	ok, verr := e.isolation.VerifyIsolation()
	if verr != nil {
		// 状態を確認できなかった。「隔離されていない」とは違うので、そう伝える。
		slog.Error("隔離ルールの確認に失敗しました", "error", verr)
		e.ackError(ctx, cmd.CommandID,
			fmt.Sprintf("isolate applied but verification failed: %s", verr))
		return
	}
	if !ok {
		slog.Error("隔離コマンドは成功しましたが、ルールが見つかりません")
		e.ackError(ctx, cmd.CommandID,
			"isolate reported success but no firewall rules are present")
		return
	}

	e.isoMu.Lock()
	saved := cmd
	e.lastIsolate = &saved
	e.isoMu.Unlock()

	slog.Warn("✓ エンドポイントが隔離されました（ルールの存在を確認）",
		"allowed_ips", allowedIPs,
		"reason", cmd.Reason,
	)
	e.ackSuccess(ctx, cmd.CommandID, nil)
}

// Unisolate restores normal network access.
func (e *Executor) Unisolate(ctx context.Context, cmd UnisolateCmd) {
	slog.Info("ネットワーク隔離を解除中", "reason", cmd.Reason)

	if err := e.isolation.Unisolate(); err != nil {
		slog.Error("隔離解除に失敗しました", "error", err)
		e.ackError(ctx, cmd.CommandID, fmt.Sprintf("unisolate failed: %s", err))
		return
	}

	// 解除も同じ。ルールが残ったまま「解除した」と報告すると、コンソール上は
	// 復旧済みなのに端末は繋がらない —— 孤児化した隔離そのものになる。
	// この形は実際に起きており、切り分けに時間を取られた。
	ok, verr := e.isolation.VerifyIsolation()
	if verr != nil {
		slog.Error("隔離解除の確認に失敗しました", "error", verr)
		e.ackError(ctx, cmd.CommandID,
			fmt.Sprintf("unisolate applied but verification failed: %s", verr))
		return
	}
	if ok {
		slog.Error("隔離解除コマンドは成功しましたが、ルールが残っています")
		e.ackError(ctx, cmd.CommandID,
			"unisolate reported success but firewall rules are still present")
		return
	}

	e.isoMu.Lock()
	e.lastIsolate = nil
	e.isoMu.Unlock()

	slog.Info("✓ 隔離を解除しました（ルールの消失を確認）")
	e.ackSuccess(ctx, cmd.CommandID, nil)
}

// KillProcess terminates a malicious process.
//
// サーバの kill_process はここを通るので、自己除外はここで行う（もう 1 本の
// kill 経路、ブロックルールのプロセス監視も同じ判定を使う。internal/selfguard）。
// 拒否したときは、指示の reason をそのまま残す —— 誰が撃たせようとしたか
// （手動・AI トリアージ・自動修復）はそこにしか出ない。
//
// ★ **cmd.ProcessName では判定しない。** テレメトリ由来で攻撃者が決められる。
// それを理由に拒否すると、悪性プロセスが edr-watchdog.exe と名乗るだけで
// kill を免れる。
func (e *Executor) KillProcess(ctx context.Context, cmd KillProcessCmd) {
	if reason, protected := selfguard.Target(int(cmd.PID)); protected {
		slog.Error("EDR 自身の監督チェーンへのプロセス終了指示を拒否しました",
			"pid", cmd.PID,
			"process", cmd.ProcessName,
			"target", reason,
			"command_id", cmd.CommandID,
			"command_reason", cmd.Reason,
		)
		e.ackError(ctx, cmd.CommandID, fmt.Sprintf(
			"kill PID %d を拒否: %s は EDR 自身の監督チェーンです", cmd.PID, reason))
		return
	}

	slog.Warn("⚠️  プロセス終了を実行中",
		"pid", cmd.PID,
		"process", cmd.ProcessName,
		"reason", cmd.Reason,
	)

	if err := e.processes.Kill(cmd.PID); err != nil {
		slog.Error("プロセス終了に失敗しました", "pid", cmd.PID, "error", err)
		e.ackError(ctx, cmd.CommandID, fmt.Sprintf("kill PID %d: %s", cmd.PID, err))
		return
	}

	slog.Info("✓ プロセスを終了しました", "pid", cmd.PID, "name", cmd.ProcessName)
	e.ackSuccess(ctx, cmd.CommandID, nil)
}

// QuarantineFile moves a suspicious file to quarantine.
func (e *Executor) QuarantineFile(ctx context.Context, cmd QuarantineFileCmd) {
	slog.Warn("⚠️  ファイル隔離を実行中",
		"path", cmd.Path,
		"reason", cmd.Reason,
	)

	// Capture file metadata BEFORE quarantine moves the file. The hash must
	// match what the YARA scanner reported, and `os.Stat` will fail after the
	// move. Failures here are non-fatal — the agent still quarantines, the
	// server just gets a partial record.
	var fileSize int64
	var fileHash string
	if info, err := os.Stat(cmd.Path); err == nil {
		fileSize = info.Size()
	}
	if h, err := hashFileSHA256Pre(cmd.Path); err == nil {
		fileHash = h
	}

	quarantineID, err := e.quarantine.Quarantine(cmd.Path)
	if err != nil {
		slog.Error("ファイル隔離に失敗しました", "path", cmd.Path, "error", err)
		e.ackError(ctx, cmd.CommandID, fmt.Sprintf("quarantine %s: %s", cmd.Path, err))
		return
	}

	slog.Info("✓ ファイルを隔離しました",
		"path", cmd.Path,
		"quarantine_id", quarantineID,
	)

	// Report to server so /quarantine UI can list and offer Restore.
	// quarantine_id is also persisted via the request body so future
	// restore commands can reference the local quarantine entry.
	// **記録が届かなかったことを、ack に載せます。**
	//
	// ファイルは端末で隔離されています。届かなかったのは記録だけです。
	// 以前はここで黙って戻り、その下の ackSuccess が無条件に成功を
	// 返していました。サーバには「隔離成功」が残り、**`/quarantine` の
	// 一覧にはその項目がありません** —— 隔離されたファイルが、画面から
	// 復元できない状態になります。
	//
	// 隔離そのものは成功なので ack は成功のままです。**失敗しているのは
	// 「一覧に出ること」で、それは別の事実です。**
	if err := e.reportQuarantineToServer(ctx, cmd.AlertID, cmd.Path, fileSize, fileHash, quarantineID); err != nil {
		slog.Error("隔離は成功しましたが、サーバに記録できませんでした。"+
			"**このファイルは /quarantine の一覧に出ず、画面から復元できません**",
			"path", cmd.Path, "quarantine_id", quarantineID, "error", err)
		e.ackSuccess(ctx, cmd.CommandID,
			[]byte(quarantineID+" (未記録: サーバの隔離一覧に出ません)"))
		return
	}

	e.ackSuccess(ctx, cmd.CommandID, []byte(quarantineID))
}

// RestoreFile restores a quarantined file.
func (e *Executor) RestoreFile(ctx context.Context, cmd RestoreFileCmd) {
	slog.Info("ファイルを復元中", "quarantine_id", cmd.QuarantineID)

	if err := e.quarantine.Restore(cmd.QuarantineID, cmd.RestorePath); err != nil {
		slog.Error("ファイル復元に失敗しました", "id", cmd.QuarantineID, "error", err)
		e.ackError(ctx, cmd.CommandID, fmt.Sprintf("restore %s: %s", cmd.QuarantineID, err))
		return
	}

	slog.Info("✓ ファイルを復元しました", "quarantine_id", cmd.QuarantineID)
	e.ackSuccess(ctx, cmd.CommandID, nil)
}

// ─── Helpers ──────────────────────────────────────────────────

func (e *Executor) ackSuccess(ctx context.Context, commandID string, result []byte) {
	e.sendAckWithRetry(ctx, commandID, true, "", result)
}

func (e *Executor) ackError(ctx context.Context, commandID, errMsg string) {
	e.sendAckWithRetry(ctx, commandID, false, errMsg, nil)
}

// sendAckWithRetry sends an ACK with exponential backoff to ensure delivery.
func (e *Executor) sendAckWithRetry(ctx context.Context, commandID string, success bool, errMsg string, result []byte) {
	if e.ack == nil {
		return
	}
	wait := ackRetryBaseWait
	for attempt := 1; attempt <= ackMaxRetries; attempt++ {
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := e.ack.SendAck(tctx, commandID, success, errMsg, result)
		cancel()
		if err == nil {
			return
		}
		slog.Warn("ACK送信失敗、リトライ中",
			"command_id", commandID,
			"attempt", attempt,
			"max", ackMaxRetries,
			"error", err,
		)
		if attempt < ackMaxRetries {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait *= 2
		}
	}
	slog.Error("ACK送信が全試行で失敗しました", "command_id", commandID)
}

func extractIP(serverURL string) string {
	return ServerHost(serverURL)
}

// ServerHost returns the host to keep reachable while isolated.
//
// **写しを持たないために公開しています。** 隔離するときに EDR サーバへの
// 経路を残さないと、**次のハートビートも届かず、解除の指示も受け取れ
// ません** —— 隔離の入口はコマンドとハートビートの2つになったので、
// 同じ答えを2箇所で出す必要がありました。
func ServerHost(serverURL string) string {
	u, err := url.Parse(serverURL)
	if err != nil || u.Hostname() == "" {
		return serverURL
	}
	return u.Hostname()
}

// hashFileSHA256Pre returns the hex SHA-256 of a file. Used pre-quarantine to
// capture the IOC fingerprint before the file is moved out of its original
// path. Best-effort: returns "" on error so reporting can proceed.
func hashFileSHA256Pre(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// reportQuarantineToServer notifies the server that a file has been
// quarantined locally so it appears in /quarantine and can later be
// restored via the UI. Hits the unauthenticated agent-facing endpoint
// /api/v1/agents/:id/quarantine-result (the protected /quarantine POST
// is for human/UI callers).
//
// **失敗は error で返します。** 端末側の隔離はすでに成功しているので
// 隔離コマンド自体は失敗しませんが、記録が届かないと `/quarantine` の
// 一覧にその項目が出ません —— 隔離されたファイルが画面から復元できなく
// なります。呼び出し側はこれを ack に載せます。
func (e *Executor) reportQuarantineToServer(ctx context.Context, alertID, path string, size int64, hash, quarantineID string) error {
	if e.edrServer == "" {
		return nil // サーバの宛先が無い構成。記録先が無いのは失敗ではありません
	}
	body, err := json.Marshal(map[string]interface{}{
		"alert_id":      alertID,
		"path":          path,
		"file_size":     size,
		"hash_sha256":   hash,
		"quarantine_id": quarantineID,
	})
	if err != nil {
		return fmt.Errorf("隔離レポートの JSON を作れません: %w", err)
	}
	endpoint := fmt.Sprintf("%s/api/v1/agents/%s/quarantine-result", e.edrServer, e.agentID)
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("隔離レポートのリクエストを作れません: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	agentauth.Apply(req)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("隔離レポートを送れません: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		// **2xx でないのは、届いていないのと同じです。** 以前はここも
		// 記録だけして戻っていました。
		return fmt.Errorf("隔離レポートが拒否されました: HTTP %d", resp.StatusCode)
	}
	slog.Info("✓ server に検疫結果を報告しました", "path", path, "quarantine_id", quarantineID)
	return nil
}

// CheckIsolationDrift compares the intended isolation state with the host's
// actual firewall state, and re-applies the rules when they have gone missing.
//
// 隔離は「一度掛けたら効き続ける」ものではない。iptables -F、ポリシーの再適用、
// ファイアウォールサービスの再起動、管理者の手作業——ルールが消える経路はいくらでも
// ある。#733 で適用直後の検証は入れたが、その後に消えた場合は誰も気づかない。
// エージェントは「隔離中」と言い続け、コンソールも封じ込め済みと表示する。
//
// 逆向き（隔離していないはずなのにルールがある）は再適用しない。管理者が意図して
// 入れたルールを消す権利はエージェントに無いし、消せば通信を壊しかねない。報告に留める。
func (e *Executor) CheckIsolationDrift(ctx context.Context) {
	e.isoMu.Lock()
	want := e.lastIsolate
	e.isoMu.Unlock()

	// 隔離していないときは間引く。VerifyIsolation はホストのファイアウォールを
	// 丸ごと列挙するので、呼ぶこと自体が高くつき、しかも自分のプロセス起動が
	// 検知される（defaultIdleDriftInterval のコメント参照）。
	if want == nil && !e.shouldCheckIdleDrift() {
		return
	}

	actual, err := e.isolation.VerifyIsolation()
	if err != nil {
		slog.Warn("隔離状態を確認できませんでした", "error", err)
		return
	}

	switch {
	case want != nil && !actual:
		slog.Error("隔離ルールが消えています。再適用します",
			"reason", want.Reason, "alert_id", want.AlertID)
		if err := e.isolation.Isolate(e.isolationAllowList(want.AllowedIPs), nil); err != nil {
			slog.Error("隔離ルールの再適用に失敗しました", "error", err)
			return
		}
		ok, verr := e.isolation.VerifyIsolation()
		if verr != nil || !ok {
			slog.Error("再適用しましたが、ルールを確認できませんでした",
				"error", verr, "確認", ok)
			return
		}
		slog.Warn("✓ 隔離ルールを再適用しました（ルールの存在を確認）")

	case want == nil && actual:
		// 起動時の照合が拾う場合もあるが、稼働中に現れたものはここで見える。
		// 消さずに報告する。
		slog.Warn("隔離していないはずですが、隔離ルールが存在します")
	}
}

// shouldCheckIdleDrift は「隔離していないとき」の読み返しを間引く。
// 呼んだ時点で次回までの時計を進めるので、呼び出し側は真を返した回だけ
// 実際の確認を行えばよい。
func (e *Executor) shouldCheckIdleDrift() bool {
	e.isoMu.Lock()
	defer e.isoMu.Unlock()

	interval := e.idleDriftInterval
	if interval <= 0 {
		interval = defaultIdleDriftInterval
	}
	nowFn := e.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()

	// 初回は必ず通す。起動直後の孤児ルール検出を遅らせない。
	if !e.lastIdleDriftCheck.IsZero() && now.Sub(e.lastIdleDriftCheck) < interval {
		return false
	}
	e.lastIdleDriftCheck = now
	return true
}
