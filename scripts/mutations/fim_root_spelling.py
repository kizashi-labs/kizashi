#!/usr/bin/env python3
"""FIM の走査 root を解決するのは、root 自体が symlink のときだけであること。

対象:
  agent/internal/collector/fim_collector.go

#1328 は root を filepath.EvalSymlinks で解決していた。EvalSymlinks はパス全体を
正規化し、Windows では 8.3 の短い名前（C:\\Users\\RUNNER~1）を長い名前に書き換える。
記録するパスがルールや「見に行けなかった」範囲の綴りと食い違い、Windows の CI で
FIM の検査 6 本が落ちた（2026-10-01）。

8.3 の名前は Linux では作れないので、同じ「祖先の綴りが書き換わる」形を、祖先に
symlink を置いた検査（TestRuleSpellingIsKeptWhenOnlyAnAncestorIsALink）で見る。
逆向き（root の symlink を辿らない）は #1328 の検査 2 本が、相対リンクの読み違いは
TestRelativeRootLinkIsReadFromItsOwnDirectory と
TestRelativeRootLinkKeepsTheRuleSpellingUnderALinkedAncestor が殺す（読み違えても
実体との照合で EvalSymlinks に戻るため、祖先が symlink の配置でないと綴りが
変わらず見分けられない）。字句で畳んだ行き先が
実体と食い違う形（親が symlink で行き先に `..`）は
TestRelativeLinkThroughSymlinkedParentWalksTheRealTarget が殺す。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

C = 'agent/internal/collector/fim_collector.go'

CASES = [
    (C, '\t\t\twalkRoot := resolveRootLink(base)\n',
        '\t\t\twalkRoot := base\n'
        '\t\t\tif r, e := filepath.EvalSymlinks(base); e == nil {\n'
        '\t\t\t\twalkRoot = r\n\t\t\t}\n',
     'root をパス全体で正規化する（#1328 の形。祖先の綴り・8.3 の名前が書き換わる）'),
    (C, '\t\t\twalkRoot := resolveRootLink(base)\n',
        '\t\t\twalkRoot := base\n',
     'root の symlink を辿らない（/bin が is a directory で読めなくなる）'),
    (C, '\t\t\t\tif !filepath.IsAbs(target) {\n'
        '\t\t\t\t\ttarget = filepath.Join(filepath.Dir(lexical), target)\n\t\t\t\t}\n',
        '',
     '相対の symlink（/bin -> usr/bin）を作業ディレクトリ基準で読む'),
    (C, '\tif lexical == p || (!isSymlink(lexical) && sameFile(lexical, p)) {\n',
        '\tif lexical == p || !isSymlink(lexical) {\n',
     '字句で畳んだ行き先を実体と照らさずに使う（親が symlink の `..` で別の中身を見る）'),
]

RUN = ('TestSymlinkedDirectoryRootIsWalked|'
       'TestUsrMergeLayoutLeavesNothingUnreadable|'
       'TestRuleSpellingIsKeptWhenOnlyAnAncestorIsALink|'
       'TestRelativeRootLinkIsReadFromItsOwnDirectory|'
       'TestRelativeLinkThroughSymlinkedParentWalksTheRealTarget|'
       'TestRelativeRootLinkKeepsTheRuleSpellingUnderALinkedAncestor')

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run', RUN, './internal/collector/'],
    cwd='agent',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
