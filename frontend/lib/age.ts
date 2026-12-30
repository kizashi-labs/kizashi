// formatAge — 「いつ数えた値か」を人の言葉にする。
//
// なぜ要るか（2026-11-19、検証 EC2 で実測）: /api/v1/ueba/summary は 30 日窓で
// **3 分 3 秒〜3 分 20 秒**かかる。サーバはそれを窓ごとに 1〜15 分覚えるので、
// 画面に出ている数字は最大 15 分前のものになる。
//
// ★**覚えを入れると「遅い」が「古い」に変わる。** 古さを出さないと、読む側は
// いまの値だと思って判断する（台帳 P4-29「測っていないものを根拠に答える」）。
//
// ★**分からないときは「いま」と言わない。** 時刻が読めなければ null を返し、
// 呼ぶ側は何も出さない。推測した古さを出すのは、古さを出さないより悪い。
export function formatAge(iso: string | undefined | null, now: Date = new Date()): string | null {
  if (!iso) return null
  const t = new Date(iso).getTime()
  if (!Number.isFinite(t)) return null

  const sec = Math.floor((now.getTime() - t) / 1000)
  // 未来の時刻（時計のずれ）。**負の経過を「-3 分前」と出さない。**
  if (sec < 0) return 'たったいま'
  if (sec < 60) return 'たったいま'
  const min = Math.floor(sec / 60)
  if (min < 60) return `${min} 分前`
  const hour = Math.floor(min / 60)
  if (hour < 24) return `${hour} 時間前`
  return `${Math.floor(hour / 24)} 日前`
}
