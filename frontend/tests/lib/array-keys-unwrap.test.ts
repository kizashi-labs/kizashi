import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

/**
 * `apiFetchList` が、サーバが実際に使っている包みを開けること。
 *
 * ★**開けないと、黙って `[]` が返ります。** 例外も警告も出ないので、
 * 画面には「0 件」として出て、**「まだ無い」と見分けがつきません。**
 *
 * 2026-10-20 にサーバの宛先と突き合わせたら、**29 か所**が開けない名前を
 * 読んでいました（`server/internal/api/list_wrapper_key_gate_test.go` が
 * 数えます）。どれも画面に永久に「0 件」と出ていたもの:
 *
 *     requests / sessions   特権アクセス（申請も稼働中セッションも空）
 *     webhooks              Webhook 設定（1 件も出ない）
 *     keys / api_keys       API キー（一覧が常に空）
 *     interactions / nodes  ハニーネット
 *     iocs / feeds          脅威インテリジェンス
 *     anomalies             UEBA
 *     tickets               SOC チケット
 *
 * Go 側のゲートは**ソースを読んで**判定します。こちらは**実際に
 * `apiFetchList` を呼んで**、1 件入れた応答から 1 件返ることを見ます ——
 * 「リストに名前がある」と「実際に開ける」は別のことなので。
 */

const API_TS = join(__dirname, '..', '..', 'lib', 'api.ts')

/** `lib/api.ts` の ARRAY_KEYS をそのまま読む（写さない）。 */
function arrayKeys(): string[] {
  const src = readFileSync(API_TS, 'utf-8')
  const m = src.match(/const\s+ARRAY_KEYS\s*=\s*\[([\s\S]*?)\]/)
  if (!m) throw new Error('ARRAY_KEYS が見つかりません')
  return m[1]
    .replace(/\/\/[^\n]*/g, '') // 配列の中の註を落とす
    .split(',')
    .map(s => s.trim().replace(/^['"`]|['"`]$/g, ''))
    .filter(s => s !== '')
}

describe('apiFetchList の包み', () => {
  beforeEach(() => {
    try {
      localStorage.setItem('edr_token', 'test-token')
    } catch {
      /* 保存できない環境でも検査は成り立つ */
    }
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('ARRAY_KEYS が読めている', () => {
    const keys = arrayKeys()
    // 探し方が壊れると、以下が全部「通った」ことになります。
    expect(keys.length).toBeGreaterThanOrEqual(40)
    for (const must of ['items', 'data', 'results']) {
      expect(keys, `${must} が取り出せていません`).toContain(must)
    }
  })

  it('どのキーの包みでも 1 件が 1 件として返る', async () => {
    const { apiFetchList } = await import('@/lib/api')

    for (const key of arrayKeys()) {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(
        new Response(JSON.stringify({ [key]: [{ id: 'x1' }], total: 1 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      const got = await apiFetchList<{ id: string }>('/api/v1/probe')
      expect(got, `包み ${key} を開けていません（**黙って 0 件になります**）`)
        .toHaveLength(1)
      vi.restoreAllMocks()
    }
  })

  it('知らない名前の包みは 0 件になる（この検査が意味を持つことの確認）', async () => {
    const { apiFetchList } = await import('@/lib/api')
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ somethingNobodyListed: [{ id: 'x1' }] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    // ★**これが 0 件になるのが、この defect の正体です。**
    // 1 件返るようになったら `apiFetchList` の実装が変わったので、
    // 上の検査の意味も変わります。
    expect(await apiFetchList('/api/v1/probe')).toHaveLength(0)
  })

  it('配列をそのまま返す応答も通る', async () => {
    const { apiFetchList } = await import('@/lib/api')
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([{ id: 'x1' }, { id: 'x2' }]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    expect(await apiFetchList('/api/v1/probe')).toHaveLength(2)
  })
})
