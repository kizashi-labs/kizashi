'use client'

// 利用者が書いた HTML（フィッシング訓練メールの本文など）を、コンソールの
// 権限を渡さずに見せる。
//
// `dangerouslySetInnerHTML` でコンソールの DOM に直接差し込むと、本文の
// `<img src=x onerror=...>` がコンソールの origin で動き、localStorage の
// JWT（edr_token）を読んで送り出せる。テンプレートは同じテナントの管理者なら
// 誰でも書けるので、別の管理者がプレビューを開いた時点で乗っ取られる。
//
// ここでは中身を `sandbox=""` の iframe に閉じ込める。属性を何も許さない
// sandbox は、スクリプト・フォーム送信・ポップアップ・親ページの遷移を止め、
// 中身を固有の origin（opaque）に置くので、親の localStorage にも cookie にも
// 届かない。CSP の meta は、sandbox を外す変更が入ったときの二重の備え。
const CSP = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src * data:; style-src 'unsafe-inline'">`

export function SandboxedHtml({
  html,
  title,
  className,
  height = 240,
}: {
  html: string
  title: string
  className?: string
  height?: number
}) {
  return (
    <iframe
      sandbox=""
      srcDoc={`<!doctype html><html><head><meta charset="utf-8">${CSP}</head><body>${html}</body></html>`}
      title={title}
      referrerPolicy="no-referrer"
      className={className}
      style={{ width: '100%', height, border: 0, background: '#fff' }}
    />
  )
}
