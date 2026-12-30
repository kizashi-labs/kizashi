#!/usr/bin/env python3
"""gen_notice.py の**判定**を留める。

この道具の価値は NOTICE を作ることではなく、**許諾型でない依存を見つけて
落ちること**にある。判定が甘くなっても NOTICE は今まで通り生成され、
出力は成功と見分けが付かない。実際 golang-etw (GPLv3) は 5 か月のあいだ
「NOTICE に載っていない」という形でしか現れなかった。

そこでここでは、生成物の見た目ではなく次の 3 つを固定する:

  1. コピーレフトのライセンス本文を GPL/AGPL/LGPL/MPL として判定できること
  2. モジュールキャッシュのパス表記（大文字の !小文字 化）を間違えないこと
  3. OR 式・AND 式の SPDX を、受領者が選べる側／厳しい側で正しく解決すること

`python3 scripts/gen_notice_test.py` で走ります。
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import gen_notice  # noqa: E402


# 実際のライセンス本文の冒頭。判定はここだけを見て行われる。
AGPL_HEAD = """                    GNU AFFERO GENERAL PUBLIC LICENSE
                       Version 3, 19 November 2007

 Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>
"""

GPL3_HEAD = """                    GNU GENERAL PUBLIC LICENSE
                       Version 3, 29 June 2007

 Copyright (C) 2007 Free Software Foundation, Inc. <https://fsf.org/>
"""

GPL2_HEAD = """                    GNU GENERAL PUBLIC LICENSE
                       Version 2, June 1991

 Copyright (C) 1989, 1991 Free Software Foundation, Inc.
"""

LGPL_HEAD = """                   GNU LESSER GENERAL PUBLIC LICENSE
                       Version 2.1, February 1999
"""

MPL_HEAD = """Mozilla Public License Version 2.0
==================================
"""

MIT_TEXT = """MIT License

Copyright (c) 2026 Someone

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
"""

APACHE_HEAD = """                                 Apache License
                           Version 2.0, January 2004
"""

BSD_BODY = [
    'Copyright 2009 The Go Authors.',
    '',
    '   * Redistributions in binary form must reproduce the above',
    'copyright notice, this list of conditions and the following disclaimer',
    'in the documentation and/or other materials provided with the',
]

ISC_TEXT = """ISC License

Copyright (c) 2026 Someone

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted.
"""


class ClassifyTest(unittest.TestCase):
    def test_copyleft_is_recognised(self):
        """コピーレフトを取りこぼさないこと。ここが本体。"""
        cases = [
            (AGPL_HEAD, "AGPL-3.0"),
            (GPL3_HEAD, "GPL-3.0"),
            (GPL2_HEAD, "GPL-2.0"),
            (LGPL_HEAD, "LGPL-3.0"),
            (MPL_HEAD, "MPL-2.0"),
        ]
        for text, want in cases:
            got = gen_notice.classify(text)
            self.assertEqual(got, want, "%r と判定された" % got)
            self.assertIn(want, gen_notice.DENIED,
                          "%s が DENIED に無い。判定できても素通りする" % want)

    def test_agpl_is_not_mistaken_for_gpl(self):
        """AGPL の本文は 'GNU GENERAL PUBLIC LICENSE' も含む。順序依存の罠。"""
        self.assertEqual(gen_notice.classify(AGPL_HEAD), "AGPL-3.0")

    def test_permissive_is_recognised(self):
        for text, want in ((MIT_TEXT, "MIT"), (APACHE_HEAD, "Apache-2.0"),
                           (ISC_TEXT, "ISC")):
            self.assertEqual(gen_notice.classify(text), want)
            self.assertIn(want, gen_notice.ALLOWED)

    def test_unknown_returns_none(self):
        """判らないものを None で返すこと。適当に MIT を返してはいけない。"""
        self.assertIsNone(gen_notice.classify("(c) 2026 私的なライセンス。転載禁止。"))
        self.assertIsNone(gen_notice.classify(""))
        self.assertIsNone(gen_notice.classify(None))

    def test_allowed_and_denied_do_not_overlap(self):
        self.assertEqual(gen_notice.ALLOWED & gen_notice.DENIED, set())


class ModuleCachePathTest(unittest.TestCase):
    def test_uppercase_is_escaped(self):
        """大文字を !小文字 にしないと、そのモジュールは「見つからない」扱いになる。

        見つからない＝ライセンス不明＝生成が止まる、で済めばまだよいが、
        除外の実装を一つ間違えると静かに一覧から落ちる。
        """
        self.assertEqual(
            gen_notice.escape_module_path("github.com/Azure/go-ntlmssp"),
            "github.com/!azure/go-ntlmssp")
        self.assertEqual(
            gen_notice.escape_module_path("github.com/BurntSushi/toml"),
            "github.com/!burnt!sushi/toml")

    def test_lowercase_is_untouched(self):
        self.assertEqual(
            gen_notice.escape_module_path("github.com/gin-gonic/gin"),
            "github.com/gin-gonic/gin")


class SpdxExpressionTest(unittest.TestCase):
    def test_or_picks_the_permissive_side(self):
        """OR は受領者が選べる。許諾型の側で受け取れる。"""
        self.assertEqual(gen_notice.normalize_spdx("MIT OR Apache-2.0"), "MIT")
        self.assertEqual(gen_notice.normalize_spdx("MPL-2.0 OR Apache-2.0"), "Apache-2.0")
        # 自社の BPF プログラムと同じ形。GPL 側しか無ければ GPL のまま。
        self.assertEqual(gen_notice.normalize_spdx("MIT OR GPL-2.0"), "MIT")

    def test_and_picks_the_stricter_side(self):
        """AND は全部を満たす必要がある。緩い方を採ってはいけない。"""
        self.assertEqual(gen_notice.normalize_spdx("MIT AND GPL-2.0"), "GPL-2.0")

    def test_and_with_unlisted_copyleft_does_not_fall_back_to_permissive(self):
        """実際に踏んだ見逃し。

        @img/sharp-* の native ビルドは "Apache-2.0 AND LGPL-3.0-or-later"。
        以前の実装は DENIED と**文字列が一致するもの**だけを探し、
        "LGPL-3.0-or-later" は "LGPL-3.0" と一致しないので見つからず、
        先頭の Apache-2.0 を返して通していた。コピーレフトを見つけるための
        道具が、コピーレフトを見逃していた。

        AND では「許諾型でない部分が 1 つでもあればそれを代表にする」。
        DENIED に載っているかどうかではなく、ALLOWED に無いかどうかで見る。
        """
        self.assertEqual(
            gen_notice.normalize_spdx("Apache-2.0 AND LGPL-3.0-or-later"),
            "LGPL-3.0")
        # 未知のライセンスとの AND も、未知の側を返して人に見せること。
        self.assertEqual(
            gen_notice.normalize_spdx("MIT AND SomeUnknownLicense"),
            "SomeUnknownLicense")

    def test_or_later_suffix_is_normalised(self):
        """接尾辞を残すと DENIED と一致せず素通りする。"""
        self.assertEqual(gen_notice.normalize_spdx("LGPL-3.0-or-later"), "LGPL-3.0")
        self.assertEqual(gen_notice.normalize_spdx("GPL-2.0+"), "GPL-2.0")
        self.assertEqual(gen_notice.normalize_spdx("GPL-3.0-only"), "GPL-3.0")
        for e in ("LGPL-3.0-or-later", "GPL-2.0+", "GPL-3.0-only"):
            self.assertIn(gen_notice.normalize_spdx(e), gen_notice.DENIED,
                          "%s が拒否されない" % e)

    def test_aliases(self):
        self.assertEqual(gen_notice.normalize_spdx("Apache-2.0"), "Apache-2.0")
        self.assertEqual(gen_notice.normalize_spdx("BSD"), "BSD-3-Clause")
        self.assertEqual(gen_notice.normalize_spdx("(MIT)"), "MIT")

    def test_empty(self):
        self.assertIsNone(gen_notice.normalize_spdx(""))
        self.assertIsNone(gen_notice.normalize_spdx(None))


class PlatformFamilyTest(unittest.TestCase):
    """OS ごとに別パッケージになる native ビルドをまとめること。

    まとめないと NOTICE が生成した OS によって変わり、CI (Linux) と
    手元 (Windows) で --check が永久に一致しない。frontend/tests/lib が
    Windows だけ違う数字を出していたのと同じ形。
    """

    def test_platform_gated_packages_are_grouped(self):
        win = {"name": "@img/sharp-win32-x64", "os": ["win32"], "cpu": ["x64"]}
        linux = {"name": "@img/sharp-linux-x64", "os": ["linux"], "cpu": ["x64"]}
        self.assertEqual(gen_notice.platform_family(win),
                         gen_notice.platform_family(linux))
        self.assertIn("@img/", gen_notice.platform_family(win))

    def test_portable_packages_are_untouched(self):
        self.assertIsNone(gen_notice.platform_family({"name": "react"}))
        self.assertIsNone(gen_notice.platform_family({"name": "@radix-ui/react-dialog"}))


class NotShippedTest(unittest.TestCase):
    """出荷物に入らないものの扱い。

    ここは「ライセンスを許す」仕組みではなく、出荷しないという**事実の記録**。
    事実でなくなったときに気づけることが要件。
    """

    def test_scope_prefix_matches_platform_variants(self):
        """@img/ のようにスコープで指定した形が、全変種に効くこと。"""
        for name in ("@img/sharp-win32-x64", "@img/sharp-linux-x64",
                     "@img/sharp-wasm32", "@img/colour"):
            self.assertIsNotNone(gen_notice.not_shipped_reason(name), name)

    def test_bare_name_matches_itself_and_derivatives(self):
        self.assertIsNotNone(gen_notice.not_shipped_reason("sharp"))
        self.assertIsNotNone(gen_notice.not_shipped_reason("sharp-linux-x64"))

    def test_unrelated_packages_are_shipped(self):
        """似た名前を巻き込まないこと。ここが広すぎると、出荷しているものが
        黙って NOTICE から消える。"""
        for name in ("react", "next", "sharpen", "@imgix/js-core",
                     "@img-utils/core"):
            self.assertIsNone(gen_notice.not_shipped_reason(name), name)

    def test_every_rule_names_where_it_is_enforced(self):
        """理由と除去箇所を持たない除外を作らせない。"""
        for rule in gen_notice.NOT_SHIPPED:
            self.assertTrue(rule.get("prefixes"))
            self.assertTrue(rule.get("why"))
            self.assertTrue(rule.get("file"))
            self.assertTrue(rule.get("marker"))

    def test_enforcement_is_verified_against_the_tree(self):
        """実際のリポジトリで、除去している記述が見つかること。"""
        root = os.path.dirname(HERE)
        self.assertEqual(gen_notice.verify_not_shipped(root), [])

    def test_missing_enforcement_is_reported(self):
        """除去の記述が消えたら気づくこと。

        これが効かないと、Dockerfile から rm の行が消えても NOTICE は
        何も言わず、「載っていない＝入っていない」が嘘になる。
        """
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            rule = gen_notice.NOT_SHIPPED[0]
            target = os.path.join(tmp, *rule["file"].split("/"))
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("FROM node:24-alpine\nRUN npm install\n")  # rm の行が無い
            problems = gen_notice.verify_not_shipped(tmp)
            self.assertTrue(problems, "除去の記述が無いのに問題として報告されない")

    def test_unreadable_file_is_reported(self):
        """ファイルごと消えた場合も黙って通さないこと。"""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            problems = gen_notice.verify_not_shipped(tmp)
            self.assertTrue(problems)


class GateTest(unittest.TestCase):
    def _dep(self, name, spdx):
        return gen_notice.Dep(name, "v1.0.0", spdx, [], "", MIT_TEXT)

    def test_copyleft_is_reported(self):
        deps = [self._dep("ok/one", "MIT"),
                self._dep("bad/two", "GPL-3.0"),
                self._dep("ok/three", "Apache-2.0")]
        bad = gen_notice.check_licenses(deps)
        self.assertEqual([d.name for d in bad], ["bad/two"])

    def test_unknown_license_is_reported(self):
        """ALLOWED にも DENIED にも無いものを通さないこと。

        「知らないライセンス」を素通りさせると、次に増える 1 件が
        何であっても静かに出荷される。
        """
        bad = gen_notice.check_licenses([self._dep("mystery/pkg", "WTFPL")])
        self.assertEqual([d.name for d in bad], ["mystery/pkg"])

    def test_all_permissive_passes(self):
        deps = [self._dep("a", "MIT"), self._dep("b", "ISC"),
                self._dep("c", "BSD-3-Clause")]
        self.assertEqual(gen_notice.check_licenses(deps), [])


class HeaderTest(unittest.TestCase):
    def test_preamble_file_replaces_the_header(self):
        """公開版は scripts/notice-preamble.txt の帰属表示を前書きに使う。"""
        root = gen_notice.ROOT
        try:
            with tempfile.TemporaryDirectory() as d:
                gen_notice.ROOT = d
                self.assertEqual(gen_notice.header(), gen_notice.HEADER)
                os.makedirs(os.path.join(d, "scripts"))
                with open(os.path.join(d, "scripts", "notice-preamble.txt"), "w", encoding="utf-8") as fh:
                    fh.write("SigmaHQ\n")
                self.assertTrue(gen_notice.build([], []).startswith("SigmaHQ\n"))
        finally:
            gen_notice.ROOT = root


class CopyrightTest(unittest.TestCase):
    def test_extracts_copyright_lines(self):
        """MIT/BSD はこの行の再掲が条件そのもの。落とすと帰属表示が消える。"""
        got = gen_notice.extract_copyrights(MIT_TEXT)
        self.assertEqual(got, ["Copyright (c) 2026 Someone"])

    def test_no_copyright_line(self):
        self.assertEqual(gen_notice.extract_copyrights(APACHE_HEAD), [])

    def test_license_body_text_is_not_mistaken_for_a_holder(self):
        """BSD 本文の折り返しを著作権者として拾っていた（実際に踏んだ）。

        「... must reproduce the above / copyright notice, this list of
        conditions ...」の 2 行目が行頭 copyright で始まる。大文字小文字を
        無視していたため、golang.org/x/crypto の NOTICE に
        「copyright notice, this list of conditions and the following
        disclaimer」が権利者として載っていた。
        **行は載っているので、目視では正しく見える。**
        """
        bsd = "\n".join(BSD_BODY)
        self.assertEqual(gen_notice.extract_copyrights(bsd),
                         ["Copyright 2009 The Go Authors"])

    def test_apache_placeholder_is_not_a_holder(self):
        """Apache-2.0 の本文に含まれる**記入例**を拾わないこと。

        「Copyright [yyyy] [name of copyright owner]」は権利者ではない。
        拾うと NOTICE に権利者の代わりにプレースホルダが載る
        (google.golang.org/grpc で実際にそうなっていた)。
        """
        apache = "   Copyright [yyyy] [name of copyright owner]"
        self.assertEqual(gen_notice.extract_copyrights(apache), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
