/**
 * 402 plan_required の message が、機械向けの符号ではなく人が読める文になること。
 *
 * 2026-12-17、検証 EC2 で SOAR の起票を試すと「チケットを作成できませんでした:
 * plan_required」と出た。`err.message` をそのまま出す画面（起票の alert、SOAR の
 * 設定の作成・接続テスト）が、サーバの `error`（`plan_required`）を表示していた。
 * 直す場所は 1 か所（`lib/api.ts`）なので、そこを試す。
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { apiFetch } from '@/lib/api'
import { planRequiredMessage } from '@/lib/planMessage'

function respond(status: number, body: unknown) {
  vi.mocked(global.fetch).mockResolvedValueOnce(
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }),
  )
}

async function caught(): Promise<Error & { status?: number; requiredPlan?: string }> {
  try {
    await apiFetch('/api/v1/soar/tickets', { method: 'POST', body: '{}' })
  } catch (e) {
    return e as Error & { status?: number; requiredPlan?: string }
  }
  throw new Error('apiFetch が throw しませんでした')
}

describe('402 plan_required の message', () => {
  beforeEach(() => {
    vi.mocked(global.fetch).mockReset()
  })

  it('必要なプランが返れば、そのプラン名で言う（符号は出さない）', async () => {
    respond(402, {
      error: 'plan_required', feature: 'soar', required_plan: 'enterprise',
      upgrade_message: 'SOAR 連携は Enterprise プランで利用できます',
    })
    const e = await caught()
    expect(e.message).toBe('この機能はEnterpriseプラン以上で利用できます')
    expect(e.message).not.toContain('plan_required')
    // 分岐に使う値は従来どおり載っている
    expect(e.status).toBe(402)
    expect(e.requiredPlan).toBe('enterprise')
  })

  it('必要なプランが無くても、符号ではなく文にする', async () => {
    respond(402, { error: 'plan_required' })
    const e = await caught()
    expect(e.message).toBe('この機能はご契約のプランでは利用できません')
  })

  it('402 以外の message は変えない（サーバの error をそのまま運ぶ）', async () => {
    respond(409, { error: 'SOAR 連携が設定されていません' })
    const e = await caught()
    expect(e.message).toBe('SOAR 連携が設定されていません')
  })

  it('知らないプラン名はそのまま出す（握りつぶさない）', () => {
    expect(planRequiredMessage('platinum')).toBe('この機能はplatinumプラン以上で利用できます')
  })
})
