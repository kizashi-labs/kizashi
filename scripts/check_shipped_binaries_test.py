#!/usr/bin/env python3
"""check_shipped_binaries.py の**判定**を留める。

この道具の価値は表を出すことではなく、**古い配布物とコピーレフト混入で
落ちること**にある。判定が甘くなっても表は今までどおり出るので、
出力は成功と見分けが付かない —— 2026-09-01 の見逃しと同じ形になる。

go も実バイナリも要らないように、`go version -m` の出力の**解析**と
**判定**だけを固定する。実物での確認は shipped-binaries.yml が毎日行う。

`python3 scripts/check_shipped_binaries_test.py` で走ります。
"""
from __future__ import annotations

import datetime
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import check_shipped_binaries as csb  # noqa: E402


def _ago(days):
    t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


# 実際の `go version -m downloads/edr-agent-linux-amd64` の出力（抜粋）。
# タブ区切りであること自体が仕様なので、そのまま貼る。
SAMPLE = "\n".join([
    "downloads/edr-agent-linux-amd64: go1.24.0",
    "\tpath\tgithub.com/edr-platform/agent/cmd/agent",
    "\tmod\tgithub.com/edr-platform/agent\t(devel)\t",
    "\tdep\tgithub.com/cilium/ebpf\tv0.16.0\th1:abc=",
    "\tdep\tgithub.com/0xrawsec/golang-etw\tv1.6.2\th1:def=",
    "\tdep\tgithub.com/edr-platform/proto/gen/go\t(devel)\t",
    "\t=>\t../proto/gen/go\t(devel)\t",
    "\tbuild\t-buildmode=exe",
    "\tbuild\tGOOS=linux",
    "\tbuild\tvcs.revision=f71fcf66ffffffffffffffffffffffffffffffff",
    "\tbuild\tvcs.time=2026-04-08T16:16:30Z",
    "\tbuild\tvcs.modified=false",
    "",
])


class ParseTest(unittest.TestCase):
    def test_build_keys_are_read(self):
        build, _ = csb.parse_build_info(SAMPLE)
        self.assertEqual(build["vcs.revision"],
                         "f71fcf66ffffffffffffffffffffffffffffffff")
        self.assertEqual(build["vcs.time"], "2026-04-08T16:16:30Z")
        self.assertEqual(build["vcs.modified"], "false")
        self.assertEqual(build["GOOS"], "linux")

    def test_third_party_deps_are_read(self):
        _, deps = csb.parse_build_info(SAMPLE)
        self.assertIn(("github.com/cilium/ebpf", "v0.16.0"), deps)
        self.assertIn(("github.com/0xrawsec/golang-etw", "v1.6.2"), deps)

    def test_local_replace_target_is_dropped(self):
        """`=> ../proto/gen/go` はリポジトリ内のソース。第三者ではない。

        落とさないと、モジュールキャッシュに実体が無いので
        「ライセンス判定不能」で毎回落ちる —— 鳴りっぱなしの検査は消される。
        """
        _, deps = csb.parse_build_info(SAMPLE)
        for mod, _ in deps:
            self.assertFalse(mod.startswith(("../", "./", "/")), mod)
        self.assertNotIn("github.com/edr-platform/proto/gen/go",
                         [m for m, _ in deps])

    def test_module_replace_target_wins(self):
        """置換先が別モジュールなら、出荷物に入るのは**置換先**。

        dep 側を残すと、実際に配っているモジュールのライセンスではなく
        要求元のライセンスを見ることになる。
        """
        text = "\n".join([
            "x: go1.24.0",
            "\tmod\texample.com/x\t(devel)\t",
            "\tdep\tgithub.com/old/lib\tv1.0.0\th1:x=",
            "\t=>\tgithub.com/fork/lib\tv1.2.3\th1:y=",
            "",
        ])
        _, deps = csb.parse_build_info(text)
        self.assertEqual(deps, [("github.com/fork/lib", "v1.2.3")])

    def test_non_go_binary_is_rejected(self):
        """Go のバイナリでないものを黙って「依存 0 件」にしないこと。"""
        build, deps = csb.parse_build_info("これはただのテキストです\n")
        self.assertIsNone(build)
        self.assertIsNone(deps)


class GateTest(unittest.TestCase):
    """main() を通した合否。**落ちることを確かめるのがここの目的。**"""

    def setUp(self):
        self._real_info = csb.go_build_info
        self._real_cache = csb.gomodcache
        self._real_read = csb.read_license_file
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

        def restore():
            csb.go_build_info = self._real_info
            csb.gomodcache = self._real_cache
            csb.read_license_file = self._real_read
        self.addCleanup(restore)

    def _downloads(self, names):
        for n in names:
            with open(os.path.join(self.tmp.name, n), "wb") as fh:
                fh.write(b"\x7fELF")
        return self.tmp.name

    def _stub(self, per_binary):
        """per_binary: 名前 -> (build辞書, deps)"""
        def fake(path):
            return per_binary[os.path.basename(path)]
        csb.go_build_info = fake

    def _licenses(self, table):
        """table: "mod@ver" -> ライセンス本文。無いものは判定不能になる。"""
        csb.gomodcache = lambda: self.tmp.name
        def fake(directory):
            key = os.path.relpath(directory, self.tmp.name).replace(os.sep, "/")
            return table.get(key), "LICENSE"
        csb.read_license_file = fake

    def _fresh(self, rev="0" * 40, days=0):
        return {"vcs.revision": rev, "vcs.time": _ago(days), "vcs.modified": "false"}

    def test_fresh_and_permissive_passes(self):
        self._stub({"edr-agent-linux-amd64": (
            self._fresh(), [("github.com/cilium/ebpf", "v0.16.0")])})
        self._licenses({"github.com/cilium/ebpf@v0.16.0": MIT})
        rc = csb.main(["--downloads", self._downloads(["edr-agent-linux-amd64"]),
                       "--no-fetch"])
        self.assertEqual(rc, 0)

    def test_stale_binary_fails(self):
        """edr-agent-linux が 5 か月前のまま配られていた形。"""
        self._stub({"edr-agent-linux": (
            self._fresh(days=146), [("github.com/cilium/ebpf", "v0.16.0")])})
        self._licenses({"github.com/cilium/ebpf@v0.16.0": MIT})
        rc = csb.main(["--downloads", self._downloads(["edr-agent-linux"]),
                       "--no-fetch"])
        self.assertEqual(rc, 1, "146 日前の配布物が通ってしまう")

    def test_stale_binary_within_threshold_passes(self):
        """閾値の内側は警告どまり。鳴りっぱなしにしないこと。"""
        self._stub({"edr-agent-linux": (
            self._fresh(days=30), [("github.com/cilium/ebpf", "v0.16.0")])})
        self._licenses({"github.com/cilium/ebpf@v0.16.0": MIT})
        rc = csb.main(["--downloads", self._downloads(["edr-agent-linux"]),
                       "--no-fetch"])
        self.assertEqual(rc, 0)

    def test_copyleft_in_a_shipped_binary_fails(self):
        """2026-09-01 の実害そのもの。

        go.mod からは golang-etw が消えているので gen_notice.py は緑になる。
        ここが落ちなければ、GPLv3 を含むバイナリは配られ続ける。
        """
        self._stub({"edr-agent-windows-amd64-prevention.exe": (
            self._fresh(), [("github.com/0xrawsec/golang-etw", "v1.6.2")])})
        self._licenses({"github.com/0xrawsec/golang-etw@v1.6.2": GPL3})
        rc = csb.main([
            "--downloads",
            self._downloads(["edr-agent-windows-amd64-prevention.exe"]),
            "--no-fetch"])
        self.assertEqual(rc, 1, "GPLv3 の配布物が通ってしまう")

    def test_unclassifiable_module_is_not_silently_allowed(self):
        """判定できないものを「問題なし」に混ぜないこと（終了コード 2）。"""
        self._stub({"edr-agent-linux-amd64": (
            self._fresh(), [("example.com/mystery", "v1.0.0")])})
        self._licenses({})
        rc = csb.main(["--downloads", self._downloads(["edr-agent-linux-amd64"]),
                       "--no-fetch"])
        self.assertEqual(rc, 2)

    def test_empty_downloads_is_not_success(self):
        """0 件は「問題なし」ではない。0 件で緑になる検査は何も守らない。"""
        rc = csb.main(["--downloads", self.tmp.name, "--no-fetch"])
        self.assertEqual(rc, 2)

    def test_non_go_file_in_downloads_fails(self):
        """配布ディレクトリに素性の分からないファイルを置かせない。

        1 件も走査できなければ「測れていない」(2) だが、他が読めている
        のに 1 件だけ読めないのは**その 1 件が異物**という意味で、違反 (1)。
        """
        self._stub({"edr-agent-linux-amd64": (self._fresh(), []),
                    "nazo.bin": (None, None)})
        rc = csb.main(["--downloads",
                       self._downloads(["edr-agent-linux-amd64", "nazo.bin"]),
                       "--skip-licenses"])
        self.assertEqual(rc, 1)

    def test_nothing_scannable_is_not_a_verdict(self):
        """1 件も読めないのは「問題なし」でも「違反」でもなく、測れていない。"""
        self._stub({"edr-agent-linux-amd64": (None, None)})
        rc = csb.main(["--downloads", self._downloads(["edr-agent-linux-amd64"]),
                       "--skip-licenses"])
        self.assertEqual(rc, 2)

    def test_sidecars_are_not_treated_as_binaries(self):
        """.sha256 / README.md を走査対象にしないこと。"""
        d = self._downloads(["edr-agent-linux-amd64",
                             "edr-agent-linux-amd64.sha256", "README.md"])
        seen = []
        def fake(path):
            seen.append(os.path.basename(path))
            return self._fresh(), [("github.com/cilium/ebpf", "v0.16.0")]
        csb.go_build_info = fake
        self._licenses({"github.com/cilium/ebpf@v0.16.0": MIT})
        self.assertEqual(csb.main(["--downloads", d, "--no-fetch"]), 0)
        self.assertEqual(seen, ["edr-agent-linux-amd64"])


MIT = """MIT License

Copyright (c) 2026 Someone

Permission is hereby granted, free of charge, to any person obtaining a copy
"""

GPL3 = """                    GNU GENERAL PUBLIC LICENSE
                       Version 3, 29 June 2007

 Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>
"""


class SharedTablesTest(unittest.TestCase):
    def test_allowed_and_denied_come_from_gen_notice(self):
        """判定表を書き写さないこと。片方だけ更新されると食い違う。"""
        import gen_notice
        self.assertIs(csb.ALLOWED, gen_notice.ALLOWED)
        self.assertIs(csb.DENIED, gen_notice.DENIED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
