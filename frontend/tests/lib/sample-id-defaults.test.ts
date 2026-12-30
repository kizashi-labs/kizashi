/**
 * 見本データの id（'a001'・'org-001'・'nb-001' など）を useState の既定値に残さない。
 *
 * 2026-12-11 の全画面巡回（型 H）で 3 件あった:
 * - /admin/attack-timeline   useState('a001')   → そのまま読み込むと /agents/a001/timeline を呼ぶ
 * - /admin/organizations     useState('org-001')→ 実在の組織と一致せず「現在の組織: —」
 * - /threat-hunting/notebook useState('nb-001') → 見本モード以外では一致しない
 */
import { describe, it, expect } from 'vitest'
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'

const root = join(__dirname, '..', '..')

// 'a001' 'org-001' 'nb-001' 'inc-002' の形（英小文字 1〜8 文字＋任意のハイフン＋0 で始まる 3 桁）
const SAMPLE_ID_DEFAULT = /useState(?:<[^>]*>)?\(\s*'([a-z]{1,8}-?0\d{2})'\s*\)/g

function sampleIdDefaults(src: string): string[] {
  return [...src.matchAll(SAMPLE_ID_DEFAULT)].map(m => m[1])
}

function tsxFiles(dir: string): string[] {
  return (readdirSync(join(root, dir), { recursive: true }) as string[])
    .filter(f => f.endsWith('.tsx'))
    .map(f => join(dir, f))
}

describe('見本 id を既定値に残さない', () => {
  it('検出の形（合成）', () => {
    expect(sampleIdDefaults("const [a, setA] = useState('a001')")).toEqual(['a001'])
    expect(sampleIdDefaults("useState<string>('nb-001')")).toEqual(['nb-001'])
    expect(sampleIdDefaults("useState('org-001')")).toEqual(['org-001'])
    expect(sampleIdDefaults("useState('')")).toEqual([])
    expect(sampleIdDefaults("useState('24h')")).toEqual([])
    expect(sampleIdDefaults("useState('2026')")).toEqual([])
  })
  it('app/・components/ に 1 件も無い', () => {
    const hits: string[] = []
    for (const f of [...tsxFiles('app'), ...tsxFiles('components')]) {
      for (const id of sampleIdDefaults(readFileSync(join(root, f), 'utf8'))) hits.push(`${f}: '${id}'`)
    }
    expect(hits).toEqual([])
  })
})
