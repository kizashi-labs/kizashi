#!/usr/bin/env python3
"""綴り違いの走査が、経路そのものを取り違えるように戻されたら。

対象:
  scripts/audit-route-spelling.js
  scripts/audit_route_spelling_test.py

この道具は「サーバに無い宛先」のうち、実は綴り違いで在るものを探す。
**経路の一覧を取り違えると、答えが全部ずれる。** gin の `router.Routes()`
と突き合わせた実測 (2026-09-25): 直す前は /api/v1 配下 1,610 本に対して
取りこぼし 112 本・捏造 82 本。直した後は 0 / 0（条件付きの登録 3 本を除く）。

1 つずつ戻して、対応するテストが赤くなることを確かめる。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

JS = 'scripts/audit-route-spelling.js'

CASES = [
    (JS, "    const src = stripLineComments(fs.readFileSync(path.join(API, f), 'utf8'))",
         "    const src = fs.readFileSync(path.join(API, f), 'utf8')",
     'コメントの中の登録文を経路として拾う（**無効にした登録が実在扱いになる**）'),
    (JS, "  return p.split('?')[0]", "  return p",
     'クエリ文字列を経路の一部として比べる（**同じ経路を「綴り違い」と報告する**）'),
    (JS, "    if (known && known.size) scope.set(p.name, [...known])", "    void known",
     '引数で受け取る群を解かない（**そこに登録された経路が「サーバに無い」になる**）'),
    (JS, "      if (!bases || !bases.length) { onUnresolved(e.recv); continue }",
         "      if (!bases || !bases.length) { continue }",
     '解けない受け手を黙って捨てる（**取りこぼしが数に出ない**）'),
    (JS, "    if (sp >= 0) typ = parts[i].slice(sp).trim()",
         "    typ = sp >= 0 ? parts[i].slice(sp).trim() : ''",
     '`a, b *gin.RouterGroup` の型を右から継がない（**最初の 1 つ以外が解けない**）'),
]

CMD = [sys.executable, 'scripts/audit_route_spelling_test.py']

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=CMD,
    cwd='.',
    build_markers=('SyntaxError:', 'IndentationError:'),
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
