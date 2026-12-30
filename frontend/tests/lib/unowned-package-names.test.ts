import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

// 画面と手順書が、こちらの持っていない名前の配布物を「取ってくる」ように
// 案内していた（コンテナイメージ・Homebrew の tap・npm・PyPI。2026-12-26 に
// どれも未登録だと確かめた）。その名前を第三者が取ると、案内どおりに実行した
// 端末で他人のものが、多くは特権付きで動く。
//
// 公開したら、その名前をここから外してよい。

const ROOT = join(process.cwd(), '..')

const UNOWNED: [string, RegExp][] = [
  ['コンテナイメージ', /ghcr\.io\/kizashiedr\/|\bedr-platform\/agent\b/],
  ['Homebrew の tap', /brew\s+(tap|install)\s+\S*edr/],
  ['npm のパッケージ', /(npm\s+(i|install|add)|yarn\s+add|pnpm\s+(i|install|add)|npx)\s+@kizashi-edr\//],
  ['PyPI のパッケージ', /pip3?\s+install\s+["']?kizashi-edr/],
]

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name)
    if (e.isDirectory()) return sources(p)
    return /\.tsx?$/.test(e.name) ? [p] : []
  })
}

const hits = (files: string[]) =>
  files.flatMap((f) => {
    const src = readFileSync(f, 'utf8')
    return UNOWNED.filter(([, re]) => re.test(src)).map(([what]) => `${f}: ${what}`)
  })

// 送っても届かない宛先と、当方のものではないリポジトリ。問い合わせ先は
// サーバの設定（useContact）から出す。
const DEAD_CONTACT = /mailto:[^"'`$\s]+@|github\.com\/your-org\/|kizashi-edr\.io/

describe('届かない宛先を案内しない', () => {
  it('検査の式が、以前の案内に当たる', () => {
    const old = [
      'href="mailto:support@kizashi.example.com"',
      'href="mailto:admin@example.com?subject=Access%20Request"',
      'href="https://github.com/your-org/kizashi-edr/issues"',
      'git clone https://github.com/your-org/edr-platform.git',
      'Documentation=https://docs.kizashi-edr.io',
    ]
    expect(old.filter((l) => !DEAD_CONTACT.test(l))).toEqual([])
    expect(DEAD_CONTACT.test('href={`mailto:${supportEmail}`}')).toBe(false)
  })

  it('画面とインストーラ', () => {
    const files = ['app', 'components', 'lib']
      .flatMap((d) => sources(join(process.cwd(), d)))
      .concat(join(ROOT, 'deploy/install/install.sh'))
      .filter((f) => existsSync(f))
    // 入力欄の記入例（placeholder）は、宛先の案内ではない。
    const shown = (f: string) => readFileSync(f, 'utf8').replace(/placeholder[:=]\s*(['"`]).*?(?<!\\)\1/g, '')
    expect(files.filter((f) => DEAD_CONTACT.test(shown(f)))).toEqual([])
  })
})

describe('持っていない名前の配布物を案内しない', () => {
  it('検査の式が、以前の案内に当たる', () => {
    const old = [
      'image: ghcr.io/kizashiedr/agent:latest',
      'image: edr-platform/agent:latest',
      'brew tap edr-platform/tap',
      'brew install edr-agent',
      'npm install @kizashi-edr/client',
      'yarn add @kizashi-edr/client',
      'pip install kizashi-edr-client',
      'pip install "kizashi-edr-client[dev]"',
    ]
    expect(old.filter((l) => !UNOWNED.some(([, re]) => re.test(l)))).toEqual([])
  })

  it('画面', () => {
    const files = ['app', 'components', 'lib'].flatMap((d) => sources(join(process.cwd(), d)))
    expect(files.length).toBeGreaterThan(100)
    expect(hits(files)).toEqual([])
  })

  it('README と SDK の手順書', () => {
    // 公開版には無い文書があるので、在るものだけを見る。
    const files = ['README.md', 'docs/SDK開発者ガイド.md', 'sdk/README.md', 'sdk/typescript/README.md', 'sdk/python/README.md']
      .map((f) => join(ROOT, f))
      .filter((f) => existsSync(f))
    expect(files.length).toBeGreaterThan(0)
    expect(hits(files)).toEqual([])
  })
})
