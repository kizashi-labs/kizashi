"""ゲートの上限・pin の錨を、値ではなく変数名で結ぶ共有ヘルパ。

以前は各仕様が上限値をリテラルで書いていた（'\tanswerReturnCeiling = 16' 等）。
その形は**上限が動くたびに静かに壊れる** —— 当たらなくなった変異は実行されず、
ゲートを守る側が外れていても緑が返る。実際 2026-09-01 の 1 日で agent 側の
錨は 3 回ずれ、「CI 緑を確認した時点では正しく、マージされた時点では既に
古い」PR まで生まれた（#927 → #930 → #943、経緯は #945 参照）。

上限は「実装が増えた分を書き写す」運用なので動くのが正常であり、動くたびに
人が 2 箇所を揃える前提の方が間違っている。**変数名**を錨にして現在値は
木から読む。変数が見つからなければ RuntimeError で仕様の読み込みごと落とす
—— 黙って当たらない錨は緑を返すが、例外は気づける。

このファイルは `_` 始まりなので run_mutations.py のローダは仕様として
読み込まない（run_mutations.py:127-128）。
"""
import io
import os
import re

# scripts/mutations/_anchors.py → リポジトリのルート
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# `\tname = 123` / `\tconst name = 123` / `const name = 123` を 1 行で捕まえる
_LINE = r'^(?P<indent>\t*)(?P<const>(?:const )?)%s\s*=\s*\d+$'


def anchor_line(gate, name):
    """ゲートの木から `name = <数値>` の行をそのまま返す。

    見つからなければ RuntimeError。**黙って当たらない錨を作るくらいなら、
    仕様の読み込みごと落ちた方がよい。**
    """
    path = os.path.join(_ROOT, *gate.split('/'))
    with io.open(path, encoding='utf-8') as fh:
        src = fh.read()
    m = re.search(_LINE % re.escape(name), src, re.M)
    if not m:
        raise RuntimeError(
            '%s が %s に見つかりません。ゲートの変数名が変わったなら、'
            'この変異仕様も追随させてください。' % (name, gate))
    return m.group(0)


def raise_ceiling(gate, name, to):
    """上限（や pin）を to に書き換える変異。錨は木の現在行、変異先は固定値。

    to が現在値と同じになったら錨と変異先が同値＝無意味な変異になるので、
    その場合も RuntimeError で落とす。
    """
    if not os.path.exists(os.path.join(_ROOT, *gate.split('/'))):
        # **ゲートのファイルそのものが無いときは、読み込みごと落とさない。**
        # 落とすと同じ仕様書の他の変異まで 1 つも検査されなくなる（公開版は
        # answered_with_a_value_test.go を同梱しないので、5 本の仕様書が丸ごと
        # 読めなかった。2026-12-18）。黙るわけではない —— `run_mutations.py
        # --check` が「<gate> がありません」として落とし、対象外にできるのは
        # NOT_SHIPPED.txt に載せた配置だけ。変数名が見つからない方は従来どおり
        # RuntimeError で落とす。
        return (gate, '<%s: ゲートが木にありません>' % name, '<%s>' % name)
    line = anchor_line(gate, name)
    mutated = re.sub(r'=\s*\d+$', '= %d' % to, line)
    if mutated == line:
        raise RuntimeError(
            '%s の現在値が変異先 %d と同じです。変異先を現在値から'
            '離してください。' % (name, to))
    return (gate, line, mutated)
