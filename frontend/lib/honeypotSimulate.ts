// ハニーポットの「模擬アクセス」で送る本文を組む。
//
// 以前の画面は本文を送らず、サーバは送信元の無い記録を作らない
// （「記録する送信元を作ることはできません」）ので、ボタンは必ず 400 で
// 終わっていた（2026-12-04 確認。台帳 P4-18 の別件）。
//
// ★送信元は**画面で利用者に選ばせる**。サーバに既定値を作らせると、
// あとから見た人にはその IP から実際にアクセスがあったとしか読めない。
// 既定に出すのは文書用に予約された 192.0.2.0/24（RFC 5737 TEST-NET-1）で、
// インターネット上に実在しないので本物の送信元と取り違えない。

export const SIMULATE_DEFAULT_SOURCE_IP = '192.0.2.10'

export interface SimulateForm {
  source_ip: string
  method: string
  path: string
}

export interface SimulateBody {
  source_ip: string
  method?: string
  path?: string
}

export function defaultSimulateForm(): SimulateForm {
  return { source_ip: SIMULATE_DEFAULT_SOURCE_IP, method: 'GET', path: '/' }
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
// IPv6 は厳密に判定しない（サーバの net.ParseIP が最終判定）。形の明らかな誤りだけ弾く。
const IPV6ISH = /^[0-9a-fA-F:.]+$/

/** 送信元として受け付けられる形か。サーバと同じく空は不可。 */
export function isSimulateSourceIP(ip: string): boolean {
  const v = ip.trim()
  if (v === '') return false
  if (IPV4.test(v)) return true
  return v.includes(':') && IPV6ISH.test(v)
}

/** 送れない形なら理由（画面にそのまま出す）を、送れるなら null を返す。 */
export function simulateFormError(form: SimulateForm): string | null {
  if (form.source_ip.trim() === '') return '送信元 IP を入力してください'
  if (!isSimulateSourceIP(form.source_ip)) return '送信元 IP が IP アドレスとして読めません'
  return null
}

/** サーバへ送る本文。空の項目は送らない。 */
export function buildSimulateBody(form: SimulateForm): SimulateBody {
  const body: SimulateBody = { source_ip: form.source_ip.trim() }
  const method = form.method.trim()
  const path = form.path.trim()
  if (method) body.method = method
  if (path) body.path = path
  return body
}
