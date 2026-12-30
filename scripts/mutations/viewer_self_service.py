#!/usr/bin/env python3
"""閲覧者（role=viewer）が、本人のアカウントに閉じた書き込みだけはできるか（台帳 P1-32）。

対象:
  server/internal/api/viewer_self_service_test.go

`viewerReadOnlyMiddleware` は GET / HEAD / OPTIONS 以外を一律に 403 にしていたので、
`must_change_password` が立った閲覧者は「変えろ」と言われたまま変えられなかった
（2026-12-02、検証 EC2 で実測）。いまは許可リスト（メソッド ＋ ルートの型）に
載った本人向けの経路だけを素通しする。

壊し方は 2 方向ある。閉じすぎ（許可リストが効かない）と、開きすぎ（他人や
テナントの状態を閲覧者が変えられる）。どちらも試験は緑のままビルドが通るので、
ここで殺せることを確かめる。

DB は要らない（ルータを丸ごと通し、届いたかどうかだけを見る）。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

RT = 'server/internal/api/router.go'
UH = 'server/internal/api/handlers/users_handler.go'

CASES = [
    # ── 閉じすぎ ──────────────────────────────────────────────────────────
    (RT, 'var viewerSelfServiceRoutes = map[string]string{\n',
         'var viewerSelfServiceRoutes = map[string]string{}\n\nvar _ = map[string]string{\n',
     '許可リストを空にする（P1-32 の再発。閲覧者が自分のパスワードを変えられない）'),
    (RT, 'viewerSelfServiceRoutes[method+" "+c.FullPath()]',
         'viewerSelfServiceRoutes[method+" "+c.Request.URL.Path]',
     '型ではなく実際のパスで引く（:id 付きの経路が一致しなくなる）'),

    # ── 開きすぎ ──────────────────────────────────────────────────────────
    (RT, 'viewerSelfServiceRoutes[method+" "+c.FullPath()]; ok {',
         'viewerSelfServiceRoutes[method+" "+c.FullPath()]; ok || true {',
     '閲覧者の書き込みを全部通す'),
    (RT, '\t"PUT /api/v1/users/:id/password":',
         '\t"PUT /api/v1/users/:id":                  "管理者の更新",\n\t"PUT /api/v1/users/:id/password":',
     '似た型の管理者の経路（他人の役割を変える）を許可リストに足す'),
    (UH, '\tif !isSelf && !isAdmin {\n\t\tc.JSON(http.StatusForbidden, gin.H{"error": "自分のパスワードのみ変更できます"})',
         '\tif false {\n\t\tc.JSON(http.StatusForbidden, gin.H{"error": "自分のパスワードのみ変更できます"})',
     'ハンドラの本人判定を外す（閲覧者が他人の :id のパスワードを変えられる）'),
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run', 'TestViewerReadOnlyMiddleware|TestViewerCanReach',
         './internal/api/'],
    cwd='server',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
