// 展開ウィザード（app/admin/agent-deployment）の「接続を確認」の判定。
//
// **以前は `/api/v1/agents?token=…&per_page=1` を引き、1 台でも返れば
// 「エージェントが接続されました」と出していた（見直し B4）。** /agents は
// token を読まないので、既に居る端末が 1 台でもあれば、何も入れていなくても
// 成功に見えた。しかも登録トークンの平文を URL に載せていた。
//
// いまは、このウィザードで発行したトークン（の ID）で入った端末だけを引く
// （GET /api/v1/settings/enrollment-tokens/:id/agents。サーバは署名の時点で
// トークンと端末を結ぶ表 agent_enrollment_token_uses から答える）。

export interface TokenEnrolledAgent {
  agent_id: string
  used_at: string
  hostname: string | null
  os_type: string | null
  agent_version: string | null
  status: string | null
  last_seen: string | null
}

export type DeploymentVerdict =
  | { kind: 'connected'; agent: TokenEnrolledAgent & { hostname: string } }
  // 証明書は発行したが、端末の行がまだ無い（取り込みが書く前）。成功とは言わない。
  | { kind: 'enrolling'; agentID: string }
  | { kind: 'none' }

export function enrolledAgentsPath(tokenID: string): string {
  return `/api/v1/settings/enrollment-tokens/${encodeURIComponent(tokenID)}/agents`
}

/** agents: the endpoints that enrolled with this wizard's token, oldest first. */
export function verdictFromTokenAgents(agents: TokenEnrolledAgent[]): DeploymentVerdict {
  // 最後に入った端末を見せる（1 回限りのトークンなので、ふつうは 1 台）。
  for (let i = agents.length - 1; i >= 0; i--) {
    const a = agents[i]
    if (a.hostname) return { kind: 'connected', agent: { ...a, hostname: a.hostname } }
  }
  if (agents.length > 0) return { kind: 'enrolling', agentID: agents[agents.length - 1].agent_id }
  return { kind: 'none' }
}
