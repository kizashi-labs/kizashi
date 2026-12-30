package middleware

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/store"
)

// AgentTokenHeader carries the per-agent REST secret.
//
// Authorization を使わないのは、agent の REST にも JWT の経路が隣り合っていて
// （forensics の結果送信など）、同じヘッダに別の意味を載せないためです。
const AgentTokenHeader = "X-Agent-Token"

// agentAuthenticatedKey is set on the gin context when the request presented
// the token bound to its :id.
const agentAuthenticatedKey = "agent_rest_authenticated"

// AgentRESTAuthMode は agent 向け REST の認証をどこまで強制するか。
type AgentRESTAuthMode string

const (
	// AgentRESTAuthEnforce: :id に結び付いた秘密値が無ければ 401。行も作らない。
	AgentRESTAuthEnforce AgentRESTAuthMode = "enforce"
	// AgentRESTAuthMigrate: **一度でも秘密値を提示できた端末**には強制し、
	// それ以外（まだ持たない端末、発行済みだが一度も提示されていない端末）は
	// 「未認証」の印を付けて通す。**行の無い ID と last_seen の無い行は通さない**
	// （enforce と同じ 401）。ハートビートは秘密値を持たない
	// 端末に 1 回だけ発行する。**移行が済んだら enforce へ。**
	//
	// 判定を「発行したか」ではなく「使えたか」にしているのは、受け取る仕組みを
	// 持たない版の端末が、発行の記録だけを残して永久に 401 になるからです
	// （2026-10-05 の実機、migration 518）。
	AgentRESTAuthMigrate AgentRESTAuthMode = "migrate"
)

// AgentRESTAuthModeFromEnv reads EDR_AGENT_REST_AUTH.
//
// 既定は migrate です。enforce を既定にすると、配備した瞬間に秘密値を
// 持たない既存の端末（平文で 8080 に送っている 2 台など）が全部 401 になり、
// 秘密値を受け取る経路も無くなります。
//
// **読めない値は enforce に倒します。** 綴りを間違えた設定が、黙って
// 緩い方で動くのがいちばん悪いからです。
func AgentRESTAuthModeFromEnv() AgentRESTAuthMode {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("EDR_AGENT_REST_AUTH")))
	switch v {
	case "", string(AgentRESTAuthMigrate):
		return AgentRESTAuthMigrate
	case string(AgentRESTAuthEnforce):
		return AgentRESTAuthEnforce
	default:
		slog.Error("EDR_AGENT_REST_AUTH の値を解釈できません。enforce として扱います",
			"value", v, "accepted", "enforce|migrate")
		return AgentRESTAuthEnforce
	}
}

// AgentTokenLookup is the part of store.AgentStore this middleware needs.
type AgentTokenLookup interface {
	AgentRESTTokenState(ctx context.Context, agentID string) (store.AgentTokenState, error)
	// MarkAgentRESTTokenUsed records the first correct presentation
	// (migration 518). 強制するかどうかの判定がこの記録に乗るので、
	// 照合に成功した経路で必ず残します。
	MarkAgentRESTTokenUsed(ctx context.Context, agentID string) error
}

// AgentRESTAuth authenticates agent-facing REST routes that name the agent in
// their :id parameter.
//
// これが無いあいだ、:id は「名乗り」でしかありませんでした。届く者は誰でも、
// 存在しない ID で端末の行を作り、既存の端末を書き換えて online に見せ、
// オフラインアラートを解決させられました（agent_heartbeat_unauth_test.go）。
//
// **一度でも秘密値を提示できた端末は、mode に関係なく強制します。** migrate が
// 緩めるのは「まだ持っていない端末」と「発行済みだが一度も提示されていない端末」
// で、提示できた端末は、その時点からなりすましに対して閉じます。
func AgentRESTAuth(lookup AgentTokenLookup, mode AgentRESTAuthMode) gin.HandlerFunc {
	return AgentRESTAuthParam(lookup, mode, "id")
}

// AgentRESTAuthParam is AgentRESTAuth for a route that names the agent in a
// parameter other than :id.
//
// **経路のパラメータ名と、ここで読む名前は一致していなければなりません。**
// 食い違うと c.Param が空を返し、すべての要求が「invalid agent id」の 401 に
// なります（正規の端末も含めて。開く方向ではなく閉じる方向に壊れる）。
// 端末向けのプロセス遮断ルール（/api/v1/process-rules/agent/:agent_id）が
// この形です。
func AgentRESTAuthParam(lookup AgentTokenLookup, mode AgentRESTAuthMode, param string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if lookup == nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "agent authentication is not configured"})
			return
		}
		agentID := c.Param(param)
		// UUID でない :id は、どの端末でもありません。DB に聞くと型の誤りで
		// 落ち、「照合できない（503）」と区別が付かなくなるので、先に断ります。
		if _, err := uuid.Parse(agentID); err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid agent id"})
			return
		}
		st, err := lookup.AgentRESTTokenState(c.Request.Context(), agentID)
		if err != nil {
			// 調べられないときは通しません。通すと、DB が揺れた瞬間が
			// そのまま認証の抜け穴になります。
			slog.Warn("agent REST 認証: 端末の秘密値を調べられませんでした", "agent_id", agentID, "error", err)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "agent authentication unavailable"})
			return
		}
		presented := c.GetHeader(AgentTokenHeader)

		if st.Matches(presented) {
			// **初めて正しく提示されたら記録する。** これ以降この端末は
			// migrate でも閉じる。書けなくても通す —— 認証は済んでいるので、
			// 記録の失敗で正規の端末を落とす理由が無い。
			if !st.TokenUsed {
				if err := lookup.MarkAgentRESTTokenUsed(c.Request.Context(), agentID); err != nil {
					slog.Warn("agent REST 認証: 秘密値の初回提示を記録できませんでした",
						"agent_id", agentID, "error", err)
				} else {
					slog.Info("agent REST 認証: 秘密値の初回提示を記録しました（以後この端末は強制）",
						"agent_id", agentID, "ip", c.ClientIP())
				}
			}
			c.Set(agentAuthenticatedKey, true)
			c.Next()
			return
		}

		// 提示が無い・合わない。強制するかは「発行したか」ではなく
		// 「**一度でも使えたか**」で決める。
		//
		// 発行済みでも一度も提示されていない端末は、受け取る仕組みを持たない
		// 古い版の可能性がある。api はハートビートで秘密値を 1 回だけ発行して
		// 応答に入れるが、それを保存できない版の端末は、記録だけが残って
		// 以後ずっと 401 になる（2026-10-05 に実機で Windows 2 台がそうなった。
		// migration 518 の注記）。**移行モードが移行できない端末を締め出す**のは
		// 移行の目的に反するので、ここは通して警告に留める。
		if st.HasToken && st.TokenUsed {
			slog.Warn("agent REST 認証: 秘密値が一致しません", "agent_id", agentID,
				"path", c.FullPath(), "presented", presented != "", "ip", c.ClientIP())
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid agent token"})
			return
		}
		if st.HasToken && mode == AgentRESTAuthMigrate {
			slog.Warn("agent REST 認証: 秘密値を発行済みだが一度も提示されていない端末を移行モードで通しました"+
				"（受け取れない版の可能性があります）",
				"agent_id", agentID, "path", c.FullPath(), "presented", presented != "", "ip", c.ClientIP())
			c.Next()
			return
		}
		if st.HasToken {
			slog.Warn("agent REST 認証: 秘密値が一致しません", "agent_id", agentID,
				"path", c.FullPath(), "presented", presented != "", "ip", c.ClientIP())
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid agent token"})
			return
		}

		if mode != AgentRESTAuthMigrate {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "agent token required"})
			return
		}
		// **migrate でも、行の無い ID と、一度も便りの無い行は通しません。**
		// 移行モードが待つのは「秘密値を受け取る前から居た端末」で、初めて
		// 見る ID ではありません。正規の端末は、REST に初めて来る時点で
		// 行と last_seen を持っています —— 登録（gRPC の Enroll）なら行と
		// 秘密値を同時に、登録トークン無しで入れた平文の端末なら gRPC の
		// ハートビートが行を作ります。
		//
		// 以前は通していたため、ハートビートが行を作り（UpdateLastSeen の
		// INSERT）、その応答で秘密値を発行していました。**受け取った秘密値で
		// 2 回目を送れば認証済み**になり、既定テナントの uninstall guard
		// （salt と digest）を受け取れました。届く者なら誰でも、偽の端末を
		// 作ってアンインストールのパスワードを手元で総当たりできた
		// （2026-10-22 に再現。agent_heartbeat_unauth_test.go）。
		//
		// 行があっても last_seen が無ければ同じです。公開の /enrollment/request
		// は自動承認のルールに合うと、秘密値の無い行を作って **その ID を
		// 呼び出し元に返していました**（照合に使う hostname・IP も本文の値）。
		// 行があるだけで通すと、その ID で同じ 2 手が mTLS の配備でも成立する。
		// その口と管理者の承認（同じ形の行を作っていた）は 2026-12-10 に
		// 閉じたが、閉じる前の行は残りうるので、この判定は外さないこと。
		if !st.Exists || !st.Seen {
			slog.Warn("agent REST 認証: 登録されていない（または一度も便りの無い）端末の ID を移行モードで断りました",
				"agent_id", agentID, "registered", st.Exists, "path", c.FullPath(), "ip", c.ClientIP())
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "unknown agent"})
			return
		}
		// migrate: まだ秘密値を持たない（登録済みの）端末。通すが、認証済みとは扱わない。
		// 件数を見て enforce へ移る判断に使うので、必ずログに出します。
		slog.Warn("agent REST 認証: 秘密値を持たない端末を移行モードで通しました",
			"agent_id", agentID, "path", c.FullPath(), "registered", st.Exists, "ip", c.ClientIP())
		c.Next()
	}
}

// AgentAuthenticated reports whether AgentRESTAuth verified this request's
// token. False in migrate mode for agents that hold none yet.
func AgentAuthenticated(c *gin.Context) bool {
	return c.GetBool(agentAuthenticatedKey)
}
