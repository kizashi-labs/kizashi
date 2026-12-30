#!/usr/bin/env python3
"""audit-route-spelling.js が経路を取り違えないこと。

この道具は「サーバに無い宛先」のうち、実は綴り違いで在るものを探す。
**経路の一覧そのものを取り違えると、答えが全部ずれる。** gin の
`router.Routes()` と突き合わせた実測 (2026-09-25):

    直す前    /api/v1 配下 1,610 本に対して、取りこぼし 112 本・捏造 82 本
    直した後  取りこぼし 0 本・捏造 0 本（条件付きの登録 3 本を除く）

合成した小さな Go の木を置いて、原因になった形を 1 つずつ確かめる。
本物の木で数を固定しないのは、経路が増えるたびに落ちる検査は、
直す理由の無い赤を出すため。

    python3 scripts/audit_route_spelling_test.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'audit-route-spelling.js')

# 合成の木。main の書き方を写してある。
ROUTER_GO = '''
package api

func (s *Server) registerRoutes() {
	api := s.router.Group("/api/v1")
	protected := api.Group("")
	s.registerWireless(protected)
	s.registerWatchlist(protected)
	darkwebRoutes(protected.Group("/threat-intel/darkweb"))
	s.registerPair(protected.Group("/alerts"), protected.Group("/rules"))

	// 無効にした登録。経路ではない。
	// protected.GET("/dashboard/stats", nothing)
	protected.GET("/audit", s.audit) // 行末のコメント: api.POST("/.../heartbeat")
	protected.GET("/docs/https://example", s.docs)
}

func (s *Server) registerWireless(protected *gin.RouterGroup) {
	wl := protected.Group("/wireless")
	wl.GET("/networks", s.w)
}

func (s *Server) registerWatchlist(protected *gin.RouterGroup) {
	admin := protected.Group("/admin")
	wl := admin.Group("/watchlist")
	wl.GET("/entries", s.x)
}

func darkwebRoutes(rg *gin.RouterGroup) {
	rg.GET("/status", h)
}

func (s *Server) registerPair(alerts, rules *gin.RouterGroup) {
	alerts.GET("/stats", h)
	rules.GET("/stats", h)
}

func (s *Server) registerOrphan(orphan *gin.RouterGroup) {
	orphan.GET("/never-called", h)
}
'''

LEDGER = '''
# 合成の台帳
GET /api/v1/audit?${params}
GET /api/v1/threat-intel/darkweb/feed/status
'''


class Tree:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix='route-spelling-')
        api = os.path.join(self.root, 'server', 'internal', 'api')
        os.makedirs(os.path.join(api, 'testdata'))
        with open(os.path.join(api, 'router.go'), 'w', encoding='utf-8') as f:
            f.write(textwrap.dedent(ROUTER_GO))
        with open(os.path.join(api, 'testdata', 'frontend_route_gaps.txt'), 'w', encoding='utf-8') as f:
            f.write(LEDGER)

    def run(self, *args):
        env = dict(os.environ, AUDIT_ROOT=self.root)
        r = subprocess.run(['node', SCRIPT, *args], env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError(f'スクリプトが失敗しました ({r.returncode}):\n{r.stderr}')
        return r.stdout

    def routes(self):
        return set(l for l in self.run('--routes').splitlines() if l)

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


class TestRouteResolution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which('node') is None:
            # **skip にしない。** node が無いなら確かめていない。
            raise RuntimeError('node が見つかりません。この検査は node が要ります')
        cls.tree = Tree()
        cls.got = cls.tree.routes()

    @classmethod
    def tearDownClass(cls):
        cls.tree.close()

    def test_a_reused_variable_name_is_resolved_per_function(self):
        """`wl` が関数ごとに別の群を指しても、取り違えないこと。

        以前はファイルに 1 つの表で解き、後に出た方が勝っていた。
        `/wireless/*` が消え、`/admin/watchlist/networks` が捏造されていた。
        """
        self.assertIn('GET /api/v1/wireless/networks', self.got)
        self.assertIn('GET /api/v1/admin/watchlist/entries', self.got)
        self.assertNotIn('GET /api/v1/admin/watchlist/networks', self.got)
        self.assertNotIn('GET /api/v1/wireless/entries', self.got)

    def test_a_group_passed_as_an_argument_is_resolved(self):
        """引数で群を受け取る関数の登録を、呼び出し元の実引数から解くこと。

        以前は `continue` で黙って捨てていた。そこに登録された経路は
        「サーバに無い」側に数えられていた。
        """
        self.assertIn('GET /api/v1/threat-intel/darkweb/status', self.got)

    def test_params_sharing_one_type_are_each_resolved(self):
        """`alerts, rules *gin.RouterGroup` の 2 つとも解くこと（Go は型を右から継ぐ）。"""
        self.assertIn('GET /api/v1/alerts/stats', self.got)
        self.assertIn('GET /api/v1/rules/stats', self.got)

    def test_commented_out_registrations_are_not_routes(self):
        """コメントの中の登録文を経路として拾わないこと。"""
        self.assertNotIn('GET /api/v1/dashboard/stats', self.got)
        self.assertFalse(any('heartbeat' in r for r in self.got), self.got)
        # 文字列の中の `//` はコメントの始まりではない（経路は残る）。
        # 経路の `//` を `/` に畳むのは以前からの正規化なので、`https:/` になる。
        self.assertIn('GET /api/v1/docs/https:/example', self.got)

    def test_an_unresolvable_receiver_is_reported_not_dropped(self):
        """どこからも呼ばれない関数の群は解けない。**黙って捨てずに数えて出すこと。**"""
        out = self.tree.run()
        self.assertIn('接頭辞を解けなかった登録: 1 本', out)
        self.assertIn('orphan', out)

    def test_a_query_string_is_not_a_spelling_difference(self):
        """`?` 以降は経路ではない。

        以前は `GET /api/v1/audit?${params}` が、登録済みの同じ `GET /api/v1/audit` を
        「綴り違い」として出していた —— この道具が区別するためだけに在る 1 点で。
        """
        out = self.tree.run('--list')
        self.assertIn('綴りまで同じ経路が登録済み: 1 本', out)
        self.assertIn('GET /api/v1/audit?${params}  =  GET /api/v1/audit', out)
        # 綴り違いの候補の一覧には出ないこと。
        listed = out.split('綴り違いの候補:')[-1]
        self.assertNotIn('audit', listed)

    def test_a_real_spelling_difference_is_still_found(self):
        """前提: 本物の綴り違い（区間 1 つの増減）は引き続き候補に出ること。

        **ここが出ないと、上の「出ない」はすべて道具が何も出さないだけかもしれない。**
        候補の相手は、引数で渡された群に登録された経路にしてある —— 以前は
        そこを捨てていたので、この台帳行は「候補なし」と報告されていた。
        """
        out = self.tree.run('--list')
        listed = out.split('綴り違いの候補:')[-1]
        self.assertIn('GET /api/v1/threat-intel/darkweb/feed/status', listed)
        self.assertIn('→ GET /api/v1/threat-intel/darkweb/status', listed)


if __name__ == '__main__':
    unittest.main(verbosity=2)
