import { describe, it, expect } from 'vitest'
import { render } from '@testing-library/react'
import { readFileSync, readdirSync, statSync } from 'fs'
import { join } from 'path'
import { SandboxedHtml } from '@/components/SandboxedHtml'

// 利用者が書いた HTML は、コンソールの DOM に直接入れない。
//
// フィッシング訓練のテンプレート本文は `dangerouslySetInnerHTML` で描かれていた。
// 同じテナントの管理者なら誰でも本文を書けるので、`<img src=x onerror=...>` を
// 仕込めば、別の管理者がプレビューを開いた時点でコンソールの origin で
// スクリプトが動き、localStorage の JWT を持ち出せた（stored XSS）。

describe('SandboxedHtml', () => {
  const payload = '<p>本文</p><img src=x onerror="window.__pwned=1">'

  it('本文を何も許さない sandbox の iframe に閉じ込め、コンソールの DOM には入れない', () => {
    const { container } = render(<SandboxedHtml html={payload} title="プレビュー" />)
    const frame = container.querySelector('iframe')
    expect(frame).not.toBeNull()
    // 空の sandbox = スクリプト・同一 origin・フォーム・ポップアップのどれも許さない
    expect(frame!.getAttribute('sandbox')).toBe('')
    expect(frame!.getAttribute('srcdoc')).toContain(payload)
    expect(frame!.getAttribute('srcdoc')).toContain("default-src 'none'")
    expect(container.querySelector('img')).toBeNull()
    expect((window as any).__pwned).toBeUndefined()
  })
})

describe('dangerouslySetInnerHTML', () => {
  function sourceFiles(dir: string, out: string[] = []): string[] {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name)
      if (statSync(p).isDirectory()) sourceFiles(p, out)
      else if (/\.(tsx?|jsx?)$/.test(name)) out.push(p)
    }
    return out
  }

  it('app / components / lib のどこにも無い（HTML を見せるなら SandboxedHtml を使う）', () => {
    const files = ['app', 'components', 'lib'].flatMap(d => sourceFiles(d))
    expect(files.length).toBeGreaterThan(100)
    const hits = files.filter(f => /dangerouslySetInnerHTML\s*=/.test(readFileSync(f, 'utf-8')))
    expect(hits).toEqual([])
  })
})
