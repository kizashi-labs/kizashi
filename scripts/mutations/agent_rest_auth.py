#!/usr/bin/env python3
"""agent 向け REST が、端末ごとの秘密値で :id を認証しているか。

対象:
  server/internal/api/agent_heartbeat_unauth_test.go
  server/internal/api/middleware/agent_token_test.go

POST /api/v1/agents/:id/heartbeat などは、2026-09-28 まで `sysAccess`
（RLS に system を名乗るだけ）しか付いておらず、届く者は誰でも:

  - 存在しない ID で端末の行を作れた
  - 既存の端末を書き換え、online に見せられた
  - 既定テナントの uninstall guard（salt と digest）を受け取れた
    —— UPSERT が guard の取得より先に走っていたため、初見の ID にも

今は X-Agent-Token（migration 501）を :id と結び付けて検証します。
enforce は秘密値が無ければ 401、migrate は秘密値を持たない端末だけを
通して 1 回だけ発行します。

DB が要ります。`TEST_DATABASE_URL` が無いと検査は skip し、変異は全部
生き残って見えます —— それは「効かない」ではなく「確かめていない」です。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

AH = 'server/internal/api/handlers/agents_handler.go'
MW = 'server/internal/api/middleware/agent_token.go'
RT = 'server/internal/api/router.go'
RN = 'server/internal/api/routes_noncore.go'
ST = 'server/internal/store/agent_rest_token.go'
ST2 = 'server/internal/store/agents.go'
IH = 'server/internal/ingestion/handler.go'

CASES = [
    # ── ルートに張ってあること ─────────────────────────────────────────────
    (RT, 'api.POST("/agents/:id/heartbeat", sysAccess, s.agentRESTAuth(), ',
         'api.POST("/agents/:id/heartbeat", sysAccess, ',
     'ハートビートから認証を外す（誰でも行を作り、書き換えられる）'),
    (RN, 'api.POST("/agents/:id/watchdog-status", sysAccess, s.agentRESTAuth(), ',
         'api.POST("/agents/:id/watchdog-status", sysAccess, ',
     'ハートビート以外の 1 本から認証を外す'),

    # ── ミドルウェアの判定 ─────────────────────────────────────────────────
    (MW, '\t\tif st.Matches(presented) {',
         '\t\tif true {',
     '秘密値を照合しない（別の値・別の端末の値でも通る）'),

    # ── 強制の判定は「発行したか」ではなく「一度でも使えたか」(migration 518) ──
    # 2026-10-05、api 1.4.24 で Windows 端末の REST ハートビートが 401 を返し
    # 続けた。秘密値を受け取る仕組みを持たない版の端末は、発行の記録だけを
    # 残し、以後ずっと「持っているのに出さない端末」として扱われる。
    (MW, '\t\tif st.HasToken && st.TokenUsed {',
         '\t\tif st.HasToken {',
     '発行済みなら強制する（受け取れない版の端末が永久に 401。2026-10-05 の再発）'),
    (MW, '\t\t\tif !st.TokenUsed {',
         '\t\t\tif false {',
     '初回提示を記録しない（提示できた端末がいつまでも強制されない）'),
    # 行を消すと SQL 文字列が壊れて「落ちた理由が検査ではない」になるので、
    # 文としては正しいまま印を引き継ぐ形に差し替える。
    (ST, 'rest_token_used_at = NULL',
         'rest_token_used_at = agents.rest_token_used_at',
     '入れ替えで「使えた」印を消さない（入れ替え後の秘密値を出せない端末が永久に 401）'),

    # ── 401 が副作用で担っていた守り。通す以上、明示的に置いてあること ──
    (AH, '\t\thostname, ips, agentVersion, osVersion, osType = "", nil, "", "", ""\n',
         '',
     '未認証の要求が申告した身元の値を信じる（届く者が誰でも端末を書き換えられる）'),
    (ST2, '\t\t\t\tip_addresses  = CASE WHEN array_length($2::inet[], 1) IS NOT NULL\n'
          '\t\t\t\t                     THEN $2::inet[] ELSE agents.ip_addresses END,',
          '\t\t\t\tip_addresses  = $2::inet[],',
     '空の IP で現在値を消す（未認証のハートビートで端末が画面と検索から消える）'),
    (MW, '\t\tif mode != AgentRESTAuthMigrate {',
         '\t\tif false {',
     'enforce でも、秘密値の無い相手を通す'),
    (MW, '\t\t\tc.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "agent authentication unavailable"})\n\t\t\treturn',
         '\t\t\tc.Next()\n\t\t\treturn',
     '照合に失敗したとき（DB 障害）に通す'),
    (MW, '\tcase "", string(AgentRESTAuthMigrate):\n\t\treturn AgentRESTAuthMigrate\n\tcase string(AgentRESTAuthEnforce):\n\t\treturn AgentRESTAuthEnforce\n\tdefault:',
         '\tcase "", string(AgentRESTAuthMigrate):\n\t\treturn AgentRESTAuthMigrate\n\tcase string(AgentRESTAuthEnforce):\n\t\treturn AgentRESTAuthEnforce\n\tdefault:\n\t\treturn AgentRESTAuthMigrate',
     '綴り違いの設定を緩い方（migrate）に倒す'),
    (ST, '\treturn subtle.ConstantTimeCompare([]byte(got), []byte(s.hash)) == 1',
         '\treturn subtle.ConstantTimeCompare([]byte(got), []byte(s.hash)) >= 0',
     '照合が何にでも一致する'),

    # ── 発行は 1 回だけ ─────────────────────────────────────────────────────
    (ST, '\t\tWHERE id = $1::uuid AND rest_token_sha256 IS NULL`,',
         '\t\tWHERE id = $1::uuid`,',
     '秘密値を何度でも発行し直す（先に受け取った端末が締め出される）'),
    (AH, '\tif !authenticated {\n\t\ttoken, err := h.Store.IssueAgentRESTTokenUnlessUsed(ctx, agentID, agentTokenReissueAfter)',
         '\tif false {\n\t\ttoken, err := h.Store.IssueAgentRESTTokenUnlessUsed(ctx, agentID, agentTokenReissueAfter)',
     '移行モードで既存の端末に秘密値を発行しない（移れなくなる）'),

    # ── 一度も提示されていない秘密値は発行し直す（2026-10-06）────────────────
    # 受け取れない版のときに発行され捨てられた秘密値が残ると、その端末が新しい
    # 版へ上がっても二度と受け取れず、enforce で締め出される。
    (AH, 'h.Store.IssueAgentRESTTokenUnlessUsed(ctx, agentID, agentTokenReissueAfter)',
         'h.Store.IssueAgentRESTTokenIfAbsent(ctx, agentID)',
     'ハートビートが、捨てられた秘密値を発行し直さない（修正前の形）'),
    (ST, '\t\t       OR (rest_token_used_at IS NULL\n',
         '\t\t       OR (false AND rest_token_used_at IS NULL\n',
     '一度も提示されていない秘密値を、いつまでも発行し直さない'),
    (ST, '\t\t       OR (rest_token_used_at IS NULL\n',
         '\t\t       OR (true\n',
     '提示済みの秘密値まで入れ替える（未認証の呼び出しが正規の端末から奪える）'),
    (ST, '\t\t                OR rest_token_issued_at < NOW() - make_interval(secs => $3))))`,',
         '\t\t                OR $3::float8 >= 0)))`,',
     '発行直後でも入れ替える（初回提示までの窓に割り込める）'),

    # 登録で入れ替えないと、応答を保存し損ねて登録し直した端末は、既に
    # 発行済みなので何も受け取れず、enforce で永久に 401 になる。
    (IH, '\tissueToken := s.store.RotateAgentRESTToken\n',
         '\tissueToken := s.store.IssueAgentRESTTokenIfAbsent\n',
     '登録で秘密値を入れ替えない（保存し損ねた端末が二度と受け取れない）'),
    (IH, '\tif renewal {\n\t\tissueToken = s.store.IssueAgentRESTTokenIfAbsent\n\t}',
         '\tif false {\n\t\tissueToken = s.store.IssueAgentRESTTokenIfAbsent\n\t}',
     '証明書の更新でも秘密値を入れ替える（保存に失敗した端末が締め出される）'),

    # ── uninstall guard ──────────────────────────────────────────────────
    (AH, '\tif authenticated && h.UninstallGuardProvider != nil {',
         '\tif h.UninstallGuardProvider != nil {',
     '未認証の相手にも guard を渡す'),
    # 修正前の順序そのもの: 行を書いた後で引き直す。
    (AH, '\tif guard != nil {\n\t\tresp["uninstall_guard"] = guard',
         '\tif guard = h.UninstallGuardProvider(c); guard != nil {\n\t\tresp["uninstall_guard"] = guard',
     'guard を UPSERT の後で、認証を見ずに引く（初見の ID に既定テナントの guard が渡る）'),
    # 負の対照が効いていること。「一切渡さない」も上の検査は通るので、
    # 認証済みの端末に届くことを別に見ている。
    (AH, '\tif guard != nil {\n\t\tresp["uninstall_guard"] = guard',
         '\tif guard != nil && false {\n\t\tresp["uninstall_guard"] = guard',
     'guard を誰にも渡さない（認証済みの端末の保護が効かなくなる）'),
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    # -run から検査を落とすと、それが見ている変異が生き残ります。
    cmd=['go', 'test', '-count=1', '-run',
         'TestHeartbeat_|TestAgentRESTRoutes_|TestIssueAgentRESTTokenIfAbsent_|TestAgentRESTAuth'
         '|TestEnroll_FreshEnrollmentAlwaysReturnsAToken|TestEnroll_RenewalDoesNotRotateTheToken'
         '|TestAgentStore_RESTTokenUsedMarker|TestAgentStore_RESTTokenReissueUnlessUsed',
         './internal/api/', './internal/api/middleware/', './internal/ingestion/',
         './internal/store/'],
    cwd='server',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
