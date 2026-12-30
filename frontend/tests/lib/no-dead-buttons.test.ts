import { describe, expect, it } from 'vitest'
import { readdirSync, readFileSync } from 'fs'
import { join, resolve } from 'path'
import ts from 'typescript'

// 押しても何も起きないボタンを画面に置かない。
//
// 2026-12-28 の棚卸しで、onClick の無い <button> が 31 個、`onClick={() => {}}` のような
// 空の処理が 3 個あった。見た目は普通のボタンなので、利用者からは「押したのに効かない」
// としか見えない。型検査も lint も通る。
//
// 直し方は 3 つ:
//   サーバに受け口がある      つなぐ
//   実装が無い機能            <Unoffered feature="…">（lib/unavailable-features.ts）
//   いまは押せないだけ        disabled にして、title に理由を書く

const ROOT = resolve(__dirname, '../..')
const HANDLER = /^on(Click|MouseDown|PointerDown|MouseUp|KeyDown|Drag)/
// 親が押下を受け取る形。<Link><button/></Link> や Radix の *Trigger asChild など。
const PARENT_HANDLES = /Trigger$|Close$|^(Link|a|label|summary)$/

export interface DeadButton { line: number; why: 'no-handler' | 'empty-handler'; text: string }

/** 中身の無い関数（`() => {}`）か。 */
function isEmptyFn(e: ts.Expression | undefined): boolean {
  if (!e) return false
  while (ts.isParenthesizedExpression(e)) e = e.expression
  return (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) &&
    !!e.body && ts.isBlock(e.body) && e.body.statements.length === 0
}

export function deadButtons(src: string, file = 'x.tsx'): DeadButton[] {
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const out: DeadButton[] = []
  const at = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const short = (n: ts.Node) => n.getText(sf).replace(/\s*className="[^"]*"/g, '').replace(/\s+/g, ' ').slice(0, 120)

  const visit = (node: ts.Node, parents: string[]) => {
    let next = parents
    if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node)) {
      const open = ts.isJsxElement(node) ? node.openingElement : node
      const tag = open.tagName.getText(sf)
      const attrs = open.attributes.properties
      const named = new Map(attrs.filter(ts.isJsxAttribute).map(a => [a.name.getText(sf), a]))
      const value = (k: string) => {
        const i = named.get(k)?.initializer
        return i && ts.isJsxExpression(i) ? i.expression : undefined
      }
      // `disabled` だけ（常に押せない）は、押せないと見て分かるので数えない。
      // `disabled={条件}` は、条件が外れれば押せるボタンに見えるので数える。
      const d = named.get('disabled')
      const alwaysDisabled = !!d && (!d.initializer || value('disabled')?.kind === ts.SyntaxKind.TrueKeyword)

      if (!alwaysDisabled) {
        // 空の処理は、自前の部品（<Toggle onChange={() => {}}>）に渡しても同じこと。
        for (const k of ['onClick', 'onChange']) {
          if (!isEmptyFn(value(k))) continue
          // 制御された input に readOnly を付ける代わりの onChange は、押す操作ではない。
          if (k === 'onChange' && /^(input|select|textarea)$/.test(tag)) continue
          out.push({ line: at(open), why: 'empty-handler', text: short(open) })
        }
        if (tag === 'button' || tag === 'Button') {
          const type = named.get('type')?.initializer?.getText(sf) ?? ''
          const submits = parents.includes('form') && !type.includes('button')
          const handled = attrs.some(ts.isJsxSpreadAttribute) ||
            [...named.keys()].some(k => HANDLER.test(k)) ||
            submits || named.has('form') || named.has('asChild') ||
            parents.some(p => PARENT_HANDLES.test(p))
          if (!handled) out.push({ line: at(open), why: 'no-handler', text: short(node) })
        }
      }
      next = [...parents, tag]
    }
    // 部品の `trigger={<button/>}` は、受け取った側が押下を受ける（BulkAlertActions の Dropdown）。
    if (ts.isJsxAttribute(node) && node.name.getText(sf) === 'trigger') next = [...parents, 'Trigger']
    ts.forEachChild(node, c => visit(c, next))
  }
  visit(sf, [])
  return out
}

function tsxFiles(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) tsxFiles(p, out)
    else if (e.name.endsWith('.tsx')) out.push(p)
  }
  return out
}

describe('押しても何も起きないボタン', () => {
  it('画面と部品に 1 つも無い', () => {
    const files = [...tsxFiles(join(ROOT, 'app')), ...tsxFiles(join(ROOT, 'components'))]
    // 走査先を間違えて 0 件になったのを「無い」と読まない。
    expect(files.length).toBeGreaterThan(20)
    const found = files.flatMap(f =>
      deadButtons(readFileSync(f, 'utf8'), f)
        .map(d => `${f.slice(ROOT.length + 1).replace(/\\/g, '/')}:${d.line} [${d.why}] ${d.text}`))
    expect(found).toEqual([])
  }, 180_000)

  const why = (jsx: string) => deadButtons(`const X = () => (${jsx})`).map(d => d.why)

  it('処理の無いボタンと、空の処理を見つける', () => {
    expect(why('<button>保存</button>')).toEqual(['no-handler'])
    expect(why('<button />')).toEqual(['no-handler'])
    expect(why('<button disabled={busy}>保存</button>')).toEqual(['no-handler'])
    expect(why('<form><button type="button">保存</button></form>')).toEqual(['no-handler'])
    expect(why('<button onClick={() => {}}>保存</button>')).toEqual(['empty-handler'])
    expect(why('<Toggle onChange={() => {}} />')).toEqual(['empty-handler'])
    expect(why('<button onClick={() => {/* あとで */}}>切替</button>')).toEqual(['empty-handler'])
    // カード全体が押せても、キーボードからこのボタンを押せるとは読み取れないので数える。
    expect(why('<div onClick={open}><button>読む</button></div>')).toEqual(['no-handler'])
  })

  it('動くボタンは数えない', () => {
    for (const ok of [
      '<button onClick={save}>保存</button>',
      '<button {...props}>保存</button>',
      '<button disabled title="準備中">保存</button>',
      '<form><button>送信</button></form>',
      '<button form="f">送信</button>',
      '<Link href="/"><button>戻る</button></Link>',
      '<DialogTrigger asChild><button>開く</button></DialogTrigger>',
      '<Dropdown trigger={<button>選ぶ</button>} />',
      '<input value={v} onChange={() => {}} />',
    ]) expect(why(ok), ok).toEqual([])
  })
})
