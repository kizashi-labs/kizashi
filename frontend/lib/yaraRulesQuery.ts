// /admin/yara-rules の一覧を取りに行く問い合わせ文字列を組み立てる。
//
// 絞り込み（有効・無効・名前の検索）はすべてサーバ側で効かせる。画面の側で
// 今のページだけを絞ると、1,000 本を超える一覧から 1 本を探せない（50 件 × 約 25 ページ）。
// 名前の検索はサーバの `search`（名前・説明の ILIKE 部分一致。`%` と `_` は文字どおり）に渡す。

export type YaraEnabledFilter = 'all' | 'enabled' | 'disabled'

export interface YaraRulesQueryInput {
  page: number
  perPage: number
  enabledFilter: YaraEnabledFilter
  search: string
}

export function buildYaraRulesQuery({ page, perPage, enabledFilter, search }: YaraRulesQueryInput): string {
  const params = new URLSearchParams()
  params.set('limit', String(perPage))
  params.set('offset', String((Math.max(1, page) - 1) * perPage))
  if (enabledFilter === 'enabled') params.set('enabled', 'true')
  if (enabledFilter === 'disabled') params.set('enabled', 'false')
  const q = search.trim()
  if (q) params.set('search', q)
  return params.toString()
}
