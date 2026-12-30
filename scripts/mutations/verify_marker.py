#!/usr/bin/env python3
"""検証サーバの印（verify-marker.sh）の「消しても錠が外れない」守りが、効いていること。

対象:
  scripts/verify_marker_test.py

2026-10-12 11:55:50Z、別のセッションが**期限内の印を `rm -f` で消した**。renew は
期限の行を足すだけなので、古い期限の文字列が印に残り、「延びていない」と grep で
確かめたつもりが当たってしまった。道具の expire なら断っていた。

それ以来、claim は印と同じ inode に影（.shadow のハードリンク）を張り、見える印が
消されても影が有効なら次の claim を断る。ここではその守りを 1 つずつ外して、
試験が赤くなることを確かめる。DB も Go も要らない。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

VM = 'scripts/verify-marker.sh'

CASES = [
    (VM, '''    if ! held && shadow_held; then
      if [ "$(marker_state "$SHADOW" | awk '{print $1}')" = valid ]; then''',
         '''    if false; then
      if [ "$(marker_state "$SHADOW" | awk '{print $1}')" = valid ]; then''',
     'claim が影を見ない（rm で消された有効な印の上に、他人が印を取れる）'),
    (VM, '''      ln -f "$MARKER" "$SHADOW" 2>/dev/null || echo''',
         '''      true || echo''',
     'claim が影を張らない（rm で錠が外れる）'),
    (VM, '''      rm -f "$SHADOW"   # 期限の過ぎた控えは片付ける''',
         '''      exit 3   # 期限の過ぎた控えは片付ける''',
     '期限の過ぎた影でも claim を断る（持ち主が消えた印が永遠に残る）'),
    (VM, '''    elif shadow_held; then
      set -- $(marker_state "$SHADOW")''',
         '''    elif false; then
      set -- $(marker_state "$SHADOW")''',
     'show が「有効な印が道具を通さずに消されています」と言わない（「なし」と見せる）'),
    (VM, '''      if shadow_held && ! same_as_shadow; then
        echo "**注意: 印が道具を通さずに作り直されています。**''',
         '''      if false; then
        echo "**注意: 印が道具を通さずに作り直されています。**''',
     'show が道具を通さずに作り直された印に気づかない'),
    (VM, '''  if ! held && shadow_held && [ "$(owner_of "$SHADOW")" = "$1" ]; then''',
         '''  if false; then''',
     '持ち主の renew / note が、消された印を戻さない'),
    (VM, '''  if ! held && shadow_held && [ "$(owner_of "$SHADOW")" = "$1" ]; then''',
         '''  if ! held && shadow_held; then''',
     '他人の renew / note でも、消された印を戻してしまう'),
    (VM, '''      if shadow_held && [ "$(owner_of "$SHADOW")" = "$who" ]; then
        rm -f "$SHADOW"''',
         '''      if false; then
        rm -f "$SHADOW"''',
     '持ち主の release が、消された印の影を片付けない（以後だれも取れない）'),
    (VM, '''    if same_as_shadow || [ "$(owner_of "$SHADOW")" = "$who" ]; then
      rm -f "$SHADOW"
    fi''',
         '',
     'release が影を残す（外したはずの印が claim を止め続ける）'),
    (VM, '''      if [ "$target" = "$MARKER" ] && same_as_shadow; then rm -f "$SHADOW"; fi''',
         '',
     'expire が影を残す'),
    (VM, '''      target="$SHADOW"''',
         '''      echo "印はありません"; exit 0''',
     'expire が見える印だけを見る（消された有効な印を「無い」と扱う）'),
    (VM, '  TTL_MIN="$2"; shift 2',
         '  shift 2',
     '--ttl を受け取るが期限に効かない（SSM 越しに期限を変えられない）'),
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['python3', 'scripts/verify_marker_test.py', '-q'],
    cwd='.',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
