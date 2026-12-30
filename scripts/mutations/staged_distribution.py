#!/usr/bin/env python3
"""ビルドと配布を分ける（agentdist.Place）が骨抜きにされたら。

対象:
  server/internal/agentdist/stage.go          （置き方の判定・入れ替え）
  server/internal/agentdist/manifest_check.go （署名待ちの見え方）
  server/internal/agentdist/manifest_metrics.go
  server/cmd/api/agent_latest_version.go       （提示する版の据え置き）
  server/cmd/api/main.go                       （据え置いた版を渡す配線）

api を作り直すたびに、以前は配布中の配布物が上書きされ、再署名するまで全端末の
自動更新が止まった（2026-09-10 に 2 回・計 7 時間、2026-10-05 18:54Z）。
**壊れても外からは何も変わらない**（作り直した直後に deliverable が 0 になる ——
直す前と同じ姿）ので、壊して落ちることを確かめる。

DB は要らない。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

ST = 'server/internal/agentdist/stage.go'
MC = 'server/internal/agentdist/manifest_check.go'
MM = 'server/internal/agentdist/manifest_metrics.go'
VER = 'server/cmd/api/agent_latest_version.go'
MAIN = 'server/cmd/api/main.go'

CASES = [
    # ── 配れている一式を守る ─────────────────────────────────────────────
    (ST, '\tif served, ok := servedSetIntact(dstDir); ok {',
         '\tif served, ok := servedSetIntact(dstDir); false && ok {',
     '署名済みの一式を守らない（**作り直すたびに全端末の更新が止まる —— 直す前の姿**）'),
    (ST, '\t\tlen(st.Missing) == 0 && len(st.Mismatched) == 0\n',
         '\t\tlen(st.Missing) == 0\n',
     '既に食い違っている一式まで守る（**誰も更新できない版に提示が固定される**）'),

    # ── 入れ替え ─────────────────────────────────────────────────────────
    (ST, '\treturn len(differ) == 0, nil\n}',
         '\treturn len(differ) >= 0, nil\n}',
     '別のイメージのために署名された一式を入れ替える（提示した版と配る中身がずれる）'),
    (ST, '\t\tif e.IsDir() || isLast(e.Name()) {\n\t\t\tcontinue\n\t\t}\n\t\tif err := put(e.Name()); err != nil {',
         '\t\tif e.IsDir() || isLast(e.Name()) || e.Name() != "" {\n\t\t\tcontinue\n\t\t}\n\t\tif err := put(e.Name()); err != nil {',
     '入れ替えで一覧と署名だけを置き、配布物を置かない'),

    # ── 署名待ちの置き場 ─────────────────────────────────────────────────
    (ST, '\t\tif len(w) > 0 {\n\t\t\t// 中身を書き換えたなら',
         '\t\tif len(w) < 0 {\n\t\t\t// 中身を書き換えたなら',
     '作り直した置き場に前の中身への一覧と署名を残す（署名済みに見える）'),
    (ST, 'updater.ParseReleaseFilename(a.Filename); ok && !inImage[a.Filename] {',
         'updater.ParseReleaseFilename(a.Filename); ok && false && !inImage[a.Filename] {',
     '防御版を署名待ちの一式に写さない（**入れ替えたあと prevention の端末が更新を受け取れない**）'),
    (ST, '\t\tif e.Name() == keep {\n\t\t\tcontinue\n\t\t}',
         '\t\tif true {\n\t\t\tcontinue\n\t\t}',
     '前のイメージの置き場を残す（どれに署名すればよいか分からない）'),
    (ST, '\t\terr := removeStaged(stagedRoot, "配布中の中身がイメージと同じになったため")\n',
         '\t\tvar err error\n',
     'イメージを戻しても古い置き場が残る（署名待ちが鳴り続ける）'),

    # ── 提示する版 ───────────────────────────────────────────────────────
    (VER, '\tif heldVersion != "" {\n\t\treturn heldVersion,',
          '\tif false {\n\t\treturn heldVersion,',
     '据え置かずビルド版を提示する（**2026-10-05 18:54Z の形**）'),
    (MAIN, 'getEnv("AGENT_LATEST_VERSION", ""), placement.HeldVersion, Version)',
           'getEnv("AGENT_LATEST_VERSION", ""), "", Version)',
     'main が据え置いた版を渡さない'),

    # ── 見え方 ───────────────────────────────────────────────────────────
    (MC, '\tst.Staged = checkStaged(binDir, served)\n', '',
     '署名待ちが画面と指標から消える（作り直した中身が届かないまま黙る）'),
    (MC, '\t\t\tif versionNotRaised(servedVersion, e.Name()) {\n',
         '\t\t\tif false {\n',
     '版を上げていない置き場を署名待ちと呼ぶ（次の版上げまで警報が鳴り続ける）'),
    (MC, '\tif err != nil {\n\t\treturn false\n\t}\n\treturn !newer\n',
         '\treturn err != nil || !newer\n',
     '版の形をしていない置き場（main-<sha>）まで署名不要と言い切る'),
    (MM, '\t\tif s == staged {\n\t\t\tv = 1\n\t\t}\n\t\tmetrics.AgentDistStaged',
         '\t\tif s == staged && false {\n\t\t\tv = 1\n\t\t}\n\t\tmetrics.AgentDistStaged',
     '署名待ちを指標に出さない'),
]

CMD = ['go', 'test', '-count=1', './internal/agentdist/', './cmd/api/']

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=CMD,
    cwd='server',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
