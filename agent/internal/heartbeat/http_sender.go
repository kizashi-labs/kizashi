package heartbeat

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/edr-platform/agent/internal/agentauth"
)

// HTTPSender implements HeartbeatSender using the EDR REST API.
// It calls POST /api/v1/agents/:id/heartbeat on the server.
// This is used as a fallback when gRPC is unavailable.
type HTTPSender struct {
	serverURL string
	agentID   string
	client    *http.Client
}

// NewHTTPSender creates an HTTPSender.
// serverURL should be like "http://203.0.113.10:8080".
func NewHTTPSender(serverURL, agentID string) *HTTPSender {
	return &HTTPSender{
		serverURL: serverURL,
		agentID:   agentID,
		client:    &http.Client{Timeout: 10 * time.Second},
	}
}

// FallbackSender tries the primary sender first; on error it falls back to the
// secondary sender. This allows gRPC to be used when available with HTTP as
// a fallback when gRPC connectivity is unavailable.
type FallbackSender struct {
	primary   HeartbeatSender
	secondary HeartbeatSender

	// fellBack は「いま二次側で送っているか」。**遷移したときだけ記録する**
	// ための状態で、30 秒ごとに同じ WARN を出さないためにあります。
	fellBack bool
	// lastErr / lastWarn は、落ち続けているあいだの理由を見えるようにする。
	//
	// ★**遷移の 1 回だけでは、本当の理由が見えなかった。** 起動直後の 1 回目は
	// 接続前で "not connected" になり、それが WARN に出る唯一の行だった。
	// 接続後も gRPC はメタデータの日本語で毎回失敗していたが、その理由は
	// DEBUG にしか出ず、Windows 2 台が 1 日以上 REST に落ちたままだった
	// （2026-10-21）。**理由が変わったとき**と、落ち続けているあいだ
	// **fallbackRemindEvery ごと**に WARN で出す。
	lastErr  string
	lastWarn time.Time
	now      func() time.Time
}

// fallbackRemindEvery は、REST に落ち続けているときに理由を出し直す間隔。
const fallbackRemindEvery = time.Hour

// NewFallbackSender wraps two senders: primary is tried first, secondary on error.
func NewFallbackSender(primary, secondary HeartbeatSender) *FallbackSender {
	return &FallbackSender{primary: primary, secondary: secondary, now: time.Now}
}

func (f *FallbackSender) SendHeartbeat(ctx context.Context, req *HeartbeatRequest) (*HeartbeatResponse, error) {
	resp, err := f.primary.SendHeartbeat(ctx, req)
	if err == nil {
		if f.fellBack {
			slog.Warn("ハートビートを gRPC（認証済み）に戻しました。身元の値はまた反映されます")
			f.fellBack = false
			f.lastErr = ""
		}
		return resp, nil
	}
	// ★**DEBUG では足りません。**
	//
	// 落ちた先（REST）は移行モードでは未認証で、サーバは #1430 以降
	// **申告した身元（hostname / IP / 版 / OS）を捨てます。** つまりここを
	// 通っているあいだ、画面の版は実体と食い違います。2026-10-06、
	// WIN-ENDPOINT-01 は 1.4.25 を稼働していたのに画面は 1.4.21 のままで、
	// **理由がここで DEBUG だったので端末のログ（既定 info）から追えません
	// でした。** 運用の既定で見える高さに上げます。
	//
	// 毎周期（30 秒）出すとログが埋まるので、**遷移したときだけ**出します。
	now := time.Now
	if f.now != nil {
		now = f.now
	}
	switch {
	case !f.fellBack:
		slog.Warn("gRPC のハートビートに失敗したので REST に落ちます。"+
			"**移行モードでは REST は未認証で、サーバは申告した版や hostname を捨てます**"+
			"（画面の版が実体と食い違います）",
			"error", err)
		f.fellBack = true
		f.lastWarn = now()
	case err.Error() != f.lastErr:
		slog.Warn("gRPC のハートビートの失敗理由が変わりました。REST で送り続けます", "error", err)
		f.lastWarn = now()
	case now().Sub(f.lastWarn) >= fallbackRemindEvery:
		slog.Warn("gRPC のハートビートが失敗し続けています。REST で送っています", "error", err,
			"since_last_report", now().Sub(f.lastWarn).Round(time.Minute).String())
		f.lastWarn = now()
	default:
		slog.Debug("gRPC heartbeat still failing, using HTTP", "error", err)
	}
	f.lastErr = err.Error()
	return f.secondary.SendHeartbeat(ctx, req)
}

func (s *HTTPSender) SendHeartbeat(ctx context.Context, req *HeartbeatRequest) (*HeartbeatResponse, error) {
	fields := map[string]interface{}{
		"hostname":        req.Hostname,
		"ip_addresses":    req.IPAddresses,
		"agent_version":   req.AgentVersion,
		"os_type":         req.OSType,
		"os_version":      req.OSVersion,
		"status":          req.Status,
		"protection_mode": req.ProtectionMode,
		// メトリクスも載せる。以前は載せておらず、REST に落ちているあいだ
		// サーバの cpu_usage が古い値のまま止まった（2026-10-21）。
		// サーバは**認証済みの要求からだけ**保存する。nil は測れていないので
		// JSON の null のまま送り、0（＝アイドル）に化けさせない。
		"cpu_usage":        req.CPUUsage,
		"memory_usage_mb":  req.MemoryUsageMB,
		"total_memory_mb":  req.TotalMemoryMB,
		"telemetry_mode":   req.TelemetryMode,
		"telemetry_detail": req.TelemetryDetail,
	}
	// 自身のメモリ上限の状態（P5-45）。gRPC の x-mem-over-limit-* と同じ 3 つ。
	// 無いときは欄ごと載せない —— サーバは列を触らず、「未報告」が
	// 「超えていない」に化けない。
	if m := req.SelfMemory; m != nil {
		fields["mem_limit_mb"] = m.LimitMB
		fields["mem_over_limit_s"] = m.OverLimitS
		fields["mem_over_limit_sustained"] = m.Sustained
	}
	// 適用済みのルールバンドルの版（台帳 P4-21）。gRPC の x-rule-bundle-version と
	// 同じもの。持っていなければ欄ごと載せない —— 空を送ると、サーバが
	// 「届いていない」と「申告しない古い版」を区別できなくなる。
	if req.RuleBundleVersion != "" {
		fields["rule_bundle_version"] = req.RuleBundleVersion
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}

	url := fmt.Sprintf("%s/api/v1/agents/%s/heartbeat", s.serverURL, s.agentID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	agentauth.Apply(httpReq)

	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		// 秘密値が無い（enforce のサーバ）か、一致しない。一致しないのは、
		// 登録し直しで新しい値を受け取れていないか、**移行時に別の誰かが
		// 先にこの端末の秘密値を受け取った**ときです。どちらも端末からは
		// 直せないので、運用者に届く言い方で出します。
		return nil, fmt.Errorf("heartbeat HTTP 401: サーバがこの端末の秘密値 (%s) を受け付けません。"+
			"端末を登録し直してください (token held=%v)", agentauth.Header, agentauth.Token() != "")
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("heartbeat HTTP %d", resp.StatusCode)
	}

	var hbResp struct {
		ShouldUnisolate bool                    `json:"should_unisolate"`
		ShouldIsolate   bool                    `json:"should_isolate"`
		UninstallGuard  *UninstallGuardMaterial `json:"uninstall_guard"`
		// AgentToken is issued once, by a server in migration mode, to an
		// agent that holds no REST secret yet.
		AgentToken string `json:"agent_token"`
	}
	// Best-effort decode — ignore errors (older servers won't have this field).
	_ = json.NewDecoder(resp.Body).Decode(&hbResp)

	// 秘密値は 1 回しか発行されません。**保存に失敗したら大きく出します** ——
	// このプロセスの間はメモリの値で送れますが、再起動すると失われ、以後の
	// REST は 401 になります。
	if hbResp.AgentToken != "" {
		if err := agentauth.Save(hbResp.AgentToken); err != nil {
			slog.Error("サーバが発行した REST の秘密値を保存できませんでした。"+
				"再起動すると失われ、REST が 401 になります", "error", err)
		} else {
			slog.Info("サーバから REST の秘密値を受け取り、保存しました")
		}
	}

	return &HeartbeatResponse{
		ShouldUnisolate: hbResp.ShouldUnisolate,
		ShouldIsolate:   hbResp.ShouldIsolate,
		UninstallGuard:  hbResp.UninstallGuard,
	}, nil
}
