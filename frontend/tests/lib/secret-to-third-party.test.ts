import { describe, it, expect } from 'vitest'
import { readFileSync } from 'fs'
import { join } from 'path'
import { filesUnder, toPosix } from './route-scan'

// **秘密を第三者のサーバへ渡していないか。**
//
// `/profile/security` の MFA 設定は、QR コードを外部サービスに作らせて
// いました:
//
//   <img src={`https://api.qrserver.com/v1/create-qr-code/?data=${
//     encodeURIComponent(setupData.otpauth_url)}`} />
//
// `otpauth_url` には **TOTP のシークレットそのもの**が入ります。つまり
// MFA を登録するたびに、二要素認証の種が第三者へ URL クエリとして送られ、
// 相手のアクセスログに平文で残ります。
//
// **実際には流出していませんでした。** CSP (`img-src 'self' data: blob:`)
// が止めていたためです。ただしそれは偶然の防御で、**画像が出ないという
// 形でだけ表面化**していました。CSP を外した配備や `next dev` では、
// そのまま送られます。
//
// しかも `/settings` の MFA 設定は最初から `qrcode.react` で**ブラウザの
// 中で** QR を作っていました。**同じ機能の画面が2つあり、片方だけが
// 壊れていた**（この repo で繰り返している形）。
//
// ここで留めるのは「外部ホストを書くな」ではありません。**アプリが
// 持っている秘密を、その URL に載せていないか**です。

// 秘密が入りうる値の綴り。**増えたら足してください。**
const SECRET_BEARING = [
  'otpauth', 'secret', 'password', 'token', 'apikey', 'api_key',
  'backup_code', 'private_key', 'credential',
]

// **ホスト名にドットを要求します。**
//
// `https://your-server/...` のような雛形（画面に出す curl コマンド）を
// 外部ホストと読むと、利用者自身のトークンを自分に見せているだけの箇所が
// 違反として挙がります。実測でそれが起きました。ドットの無いホストは
// プレースホルダか社内名で、**第三者ではありません**。
const EXTERNAL_URL = /https?:\/\/(?!localhost|127\.0\.0\.1)[^\s'"`)}/]*\.[^\s'"`)}/]+/

// **テンプレートリテラル単位で見ます。行単位では捕まりません。**
//
// 元の欠陥はこう書かれていました:
//
//   src={`https://api.qrserver.com/...&data=${encodeURIComponent(
//     setupData.otpauth_url
//   )}`}
//
// URL と `otpauth_url` が**別の行**にあるので、行を1本ずつ見る走査は
// 素通りします。実際、最初にそう書いて、**壊れたコードを捕まえられて
// いませんでした**。壊れた形で落ちることを確かめずに書いた検査は、
// 何も留めていないのと同じです。下の判定テストに元の形をそのまま
// 入れてあります。
//
// エスケープ済みバックティックを含むリテラルは正確に切れませんが、
// この検査の目的には足ります。
function templateLiterals(src: string): string[] {
  // `s` フラグは付けません（tsconfig の target が es2018 未満で TS1501）。
  // **付けなくても動きます** —— `.` を使っておらず、`[^`]` は改行も含むため。
  return src.match(/`[^`]*`/g) ?? []
}

// **判定を切り出してあります。** これを潰す変異を殺せるようにするため。
export function leaksSecretToThirdParty(literal: string): boolean {
  if (!EXTERNAL_URL.test(literal)) return false
  // 埋め込み（`${...}`）の中身だけを見る。**文字どおり書かれた
  // プレースホルダ（`?token=[トークン]`）は流出ではありません。**
  const interpolations = literal.match(/\$\{[\s\S]*?\}/g) ?? []
  return interpolations.some((expr) =>
    SECRET_BEARING.some((k) => expr.toLowerCase().includes(k)),
  )
}

describe('秘密を第三者のサーバへ渡していないこと', () => {
  it('外部ホストの URL に、秘密を埋め込んでいる箇所が無い', () => {
    const offenders: string[] = []
    let scanned = 0
    for (const file of filesUnder(join(process.cwd(), 'app'), ['.tsx', '.ts'])) {
      scanned++
      const src = readFileSync(file, 'utf8')
      const rel = toPosix(file).split('/app/').pop() ?? file
      for (const lit of templateLiterals(src)) {
        if (leaksSecretToThirdParty(lit)) {
          offenders.push(`app/${rel}: ${lit.slice(0, 90)}…`)
        }
      }
    }
    // **「違反 0 件」と「何も読んでいない」は同じ形をしています。**
    expect(
      scanned,
      '走査した file が少なすぎます。**違反が無いのではなく、読めていない可能性があります**',
    ).toBeGreaterThan(20)
    expect(
      offenders,
      '外部ホストの URL に秘密を埋め込んでいます。**相手のアクセスログに平文で残ります**。' +
        'QR ならブラウザ内で作れます（qrcode.react、/settings が既にそうしています）: ' +
        offenders.join(' / '),
    ).toEqual([])
  })

  it('判定が本物を見分ける', () => {
    // **元の欠陥そのもの**（複数行）。これを潰すと検査は何も留めません。
    const real = [
      '`https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=${encodeURIComponent(',
      '  setupData.otpauth_url',
      ')}`',
    ].join(String.fromCharCode(10))
    expect(leaksSecretToThirdParty(real)).toBe(true)

    // 誤検出させてはいけないもの（実測でこの4つが挙がった）。
    expect(leaksSecretToThirdParty('`curl -X POST https://api.example.com/oauth/token`')).toBe(false)
    expect(leaksSecretToThirdParty('`http://[IP]:8080/api/v1/ingest/wazuh?token=[トークン]`')).toBe(false)
    expect(leaksSecretToThirdParty("`https://taxii.cert.gov.jp/taxii/ auth_type: 'token'`")).toBe(false)
    expect(leaksSecretToThirdParty('`https://docs.example.com/${page}`')).toBe(false)

    // 自分のホストは対象外。
    expect(leaksSecretToThirdParty('`http://localhost:3000/x?s=${secret}`')).toBe(false)

    // **画面に出す雛形も対象外。** 利用者自身のトークンを、その利用者に
    // 見せているだけで、どこへも送っていません（実測でこれが挙がった）。
    expect(
      leaksSecretToThirdParty(
        '`curl -X POST https://your-server/api/v1/ingest/${source.name} -H "X-Ingest-Token: ${source.token}"`',
      ),
    ).toBe(false)
  })
})
