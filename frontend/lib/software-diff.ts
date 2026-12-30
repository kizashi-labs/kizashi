// ソフトウェア変更履歴（`app/software/diff/page.tsx`）の応答を写す層。
//
// 画面が想定していた形は、サーバが返す形と3か所で違っていました。
// どれも 404 の帯では見えず、経路を直しただけでは表が空のままになります。
//
//   1. 経路      `/endpoints/:id/software/diffs` → 登録は `/agents/:id/…`
//   2. 封筒      配列ではなく `{ diffs, count }`。`diffs` は
//                `apiFetchList` の既知キー（ARRAY_KEYS）に無いので、
//                そのまま渡すと**常に空配列**が返ります
//   3. 項目名    `computed_at` / `installed` ではなく `diff_date` / `added`
//
// 写す関数をここに置くのは、Next.js の App Router がページファイルからの
// export を default と決まった数個に限っているからです（page.tsx に置くと
// `npm run build` だけが落ちます。lib/ueba.ts に同じ注記があります）。

/**
 * サーバの `store.SoftwareItem` そのまま。
 *
 * **発行元は持っていません。** `endpoint_software` から名前とバージョン
 * だけを写しているためで、画面の表にあった「発行元」列は実装当初から
 * `—` 以外を出せませんでした。
 */
export interface SoftwareItem {
  name: string
  version: string
}

/** サーバの `store.SoftwareDiff`（`software_inventory_diffs` の1行）。 */
export interface SoftwareDiff {
  id: string
  agent_id: string
  diff_date: string
  added: SoftwareItem[]
  removed: SoftwareItem[]
  added_count: number
  removed_count: number
  created_at: string
}

/**
 * 1行を画面の形に写します。
 *
 * `added` / `removed` は jsonb なので null で返り得ます。件数を数える前に
 * 配列へ正規化しておかないと、1件の null で画面全体が落ちます。
 */
export function normalizeDiff(d: any): SoftwareDiff {
  return {
    id: String(d?.id ?? ''),
    agent_id: String(d?.agent_id ?? ''),
    diff_date: String(d?.diff_date ?? d?.created_at ?? ''),
    added: Array.isArray(d?.added) ? d.added : [],
    removed: Array.isArray(d?.removed) ? d.removed : [],
    added_count: Number(d?.added_count ?? 0),
    removed_count: Number(d?.removed_count ?? 0),
    created_at: String(d?.created_at ?? ''),
  }
}

/** `{ diffs, count }` を開いて一覧にします。配列で来た場合もそのまま通します。 */
export function diffsFromResponse(r: any): SoftwareDiff[] {
  const raw = Array.isArray(r) ? r : (r?.diffs ?? [])
  return (Array.isArray(raw) ? raw : []).map(normalizeDiff)
}
