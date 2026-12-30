package handlers

// リクエストのテナントを解く共有の関数。uninstall_protection_handler.go から
// 切り出した。
//
// **公開版（Kizashi）はこのファイルを同梱し、アンインストール保護は同梱しない**
// （scripts/public-snapshot/EXCLUDE.txt の §20.2）。tenantOf は端末・アラート・
// 隔離など公開版にもあるハンドラが使うので、保護の側に置くと公開版の server が
// ビルドできない（2026-12-18 に止まっていた）。

import (
	"context"

	"github.com/gin-gonic/gin"

	"github.com/edr-platform/server/internal/store"
)

// DefaultTenantID is the tenant a single-tenant deployment operates as. It
// matches the row migration 200 seeds, and mirrors how the rest of the API
// treats an absent tenant_id.
const DefaultTenantID = "00000000-0000-0000-0000-000000000001"

// tenantScope resolves the tenant for a request and returns a context that
// carries it.
//
// **返す context が肝心です。** uninstall_guards / uninstall_attempts の RLS
// からは「app.tenant_id が未設定なら全テナント可」の抜け道を落としました
// (migration 446)。抜け道が無くなった以上、この2表を触る接続は必ず
// `app.tenant_id` を持っていなければならず、それを張るのは
// `store.Connect` の PrepareConn です —— **見ているのは ctx だけ**なので、
// gin の `c.Get("tenant_id")` に入っているだけでは張られません。
//
// tenantMiddleware は JWT にテナントがあるときだけ ctx に入れます。
// **単一テナント配備の JWT はテナントを持たない**ので、そこが素通りして
// いました。tenantOf が既定テナントに落としていた値を、そのまま ctx にも
// 載せます。載せないと、抜け道を外した瞬間に管理コンソールの
// アンインストール保護が 0 件になります。
func tenantScope(c *gin.Context) (string, context.Context) {
	tid := DefaultTenantID
	if v, ok := c.Get("tenant_id"); ok {
		if s, _ := v.(string); s != "" {
			tid = s
		}
	}
	return tid, context.WithValue(requestCtx(c), store.TenantContextKey{}, tid)
}

// requestCtx — `c.Request` が nil でも落ちない ctx。
//
// **gin.Context は Request 無しでも作れます。** `gin.CreateTestContext`
// が返すのがその形で、`tenantOf` の検査（テナントの解決だけを見るもの）は
// Request を付けません。`c.Request.Context()` を直に書くと、**解決の
// 仕方を変えただけでその検査が nil 参照で落ちます** —— 実際に落ちました。
func requestCtx(c *gin.Context) context.Context {
	if c.Request == nil {
		return context.Background()
	}
	return c.Request.Context()
}

// tenantOf resolves the tenant for a request, falling back to the default
// tenant in single-tenant deployments — the same convention as the rest of the
// API (see AgentHandler.ensureAgentInTenant).
func tenantOf(c *gin.Context) string {
	tid, _ := tenantScope(c)
	return tid
}
