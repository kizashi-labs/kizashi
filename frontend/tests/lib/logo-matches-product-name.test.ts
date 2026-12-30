import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

// ロゴの 1 文字は製品名（Kizashi）の頭文字。製品名だけを変えて、
// 紹介ページとアイコンに旧名の「V」が残っていた。

function tsxFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name)
    if (e.isDirectory()) return tsxFiles(p)
    return e.name.endsWith('.tsx') ? [p] : []
  })
}

describe('ロゴの文字は製品名の頭文字', () => {
  it('画面に「V」1 文字だけの要素が無い', () => {
    const files = ['app', 'components'].flatMap((d) => tsxFiles(join(process.cwd(), d)))
    // 0 件だと下の検査は何も見ずに通る。
    expect(files.length).toBeGreaterThan(20)
    expect(files.filter((f) => />\s*V\s*</.test(readFileSync(f, 'utf8')))).toEqual([])
  })

  it('紹介ページのロゴは、ヘッダーとフッターの両方が「N」', () => {
    const src = readFileSync(join(process.cwd(), 'app/landing/page.tsx'), 'utf8')
    expect(src.match(/>N<\/span>/g)).toHaveLength(2)
  })

  it('アイコン画像の文字が「N」', () => {
    const svg = readFileSync(join(process.cwd(), 'public/icons/icon.svg'), 'utf8')
    expect(svg.match(/<text[^>]*>([^<]*)<\/text>/)?.[1]).toBe('N')
  })
})
