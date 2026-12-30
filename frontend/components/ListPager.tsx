'use client'

/** 「1〜50 件目 / 全 2,425 件」と前後の送り。total はサーバの総数を渡す。 */
export function ListPager({ page, pageSize, total, onPage }: {
  page: number
  pageSize: number
  total: number
  onPage: (page: number) => void
}) {
  if (total <= 0) return null
  const last = Math.ceil(total / pageSize)
  const from = (page - 1) * pageSize + 1
  const btn = 'rounded-lg border border-[#1e2d42] px-3 py-1.5 hover:text-white disabled:cursor-not-allowed disabled:opacity-40'
  return (
    <nav aria-label="ページ送り" className="flex items-center justify-between px-4 py-3 text-xs text-[#7d92b0]">
      <span>
        {from <= total ? `${from.toLocaleString()}〜${Math.min(page * pageSize, total).toLocaleString()} 件目 / ` : ''}
        全 {total.toLocaleString()} 件
      </span>
      <span className="flex items-center gap-2">
        <button type="button" className={btn} disabled={page <= 1} onClick={() => onPage(Math.min(page - 1, last))}>前へ</button>
        <span>{page} / {last}</span>
        <button type="button" className={btn} disabled={page >= last} onClick={() => onPage(page + 1)}>次へ</button>
      </span>
    </nav>
  )
}
