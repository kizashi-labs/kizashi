#!/usr/bin/env python3
"""verify-marker.sh の判定そのものを留める。

**この道具が壊れると、壊れたことが見えない。** 他人の印を上書きしても
「印を取りました」と言い、検証中の api を別のセッションが平気で入れ替える
（2026-09-24 の #1229、2026-10-05 の 20:20Z と 21:10Z）。

いちばん高くつく壊れ方は「他人の印を黙って消す」ほうなので、ここは
**上書きしたら落ちる・他人の印を消したら落ちる**ことを重点的に留めます。

`python3 scripts/verify_marker_test.py` で走ります。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "verify-marker.sh")

# 2026-10-05 に上書きされた、実在した印の形。
OTHERS = "mTLS 一斉切り替え（ingestion/api 再作成・全端末切断あり） 開始 2026-10-05T19:28Z\n"
# 持ち主が session-20261006 の印（追記・延長が通るほうの素材）。
MINE = "session-20261006 1.4.24 の実機確認 開始 2026-10-06T08:48Z 期限 2026-10-06T10:48Z\n"


class VerifyMarkerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.marker = os.path.join(self.dir.name, ".verify-in-progress")

    def tearDown(self) -> None:
        self.dir.cleanup()

    def run_script(self, *args: str, via_stdin: bool = False, path: str | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ, VERIFY_MARKER=self.marker)
        if path:
            env["PATH"] = path + os.pathsep + env["PATH"]
        if via_stdin:
            # 手元から `ssh host 'bash -s' -- … < scripts/verify-marker.sh` で流す形と同じ。
            with open(SCRIPT, "rb") as f:
                return subprocess.run(["bash", "-s", "--", *args], stdin=f, env=env,
                                      capture_output=True, text=True)
        return subprocess.run(["bash", SCRIPT, *args], env=env, capture_output=True, text=True)

    def read(self) -> str:
        with open(self.marker, encoding="utf-8") as f:
            return f.read()

    def write(self, text: str) -> None:
        with open(self.marker, "w", encoding="utf-8") as f:
            f.write(text)

    # ── 取る ─────────────────────────────────────────

    def test_claim_creates_the_marker_with_owner_first(self) -> None:
        r = self.run_script("claim", "#1229", "api=local-3337b71b", "を固定")
        self.assertEqual(r.returncode, 0, r.stderr)
        line = self.read()
        self.assertTrue(line.startswith("#1229 api=local-3337b71b を固定 開始 "), line)
        # 開始だけでなく**期限も書かれる**こと。期限が無い印は、持ち主が消えたとき
        # 読む側が閾値を当て推量するしか無くなります（2026-10-05 / 10-06 の 2 件）。
        self.assertRegex(line, r"開始 \d{4}-\d\d-\d\dT\d\d:\d\dZ 期限 \d{4}-\d\d-\d\dT\d\d:\d\dZ\n$")

    def test_claim_refuses_to_overwrite_someone_elses_marker(self) -> None:
        """**2026-10-05 20:20Z の形。** 他人の印があるとき、取れずに失敗し、中身を出す。"""
        self.write(OTHERS)
        r = self.run_script("claim", "session-20261006", "api 1.4.24 焼き直し")
        self.assertEqual(r.returncode, 3)
        self.assertIn("mTLS 一斉切り替え", r.stderr)
        self.assertEqual(self.read(), OTHERS, "他人の印が書き換わっています")

    def test_claim_refuses_even_its_own_existing_marker(self) -> None:
        """自分の印でも取り直さない。開始時刻が書き換わると「いつから」が消える。"""
        self.assertEqual(self.run_script("claim", "#1229", "a").returncode, 0)
        before = self.read()
        self.assertEqual(self.run_script("claim", "#1229", "b").returncode, 3)
        self.assertEqual(self.read(), before)

    def test_empty_marker_counts_as_absent(self) -> None:
        """空のファイルは誰の作業も守っていない（CLAUDE.md の確認も -s で見る）。"""
        self.write("")
        r = self.run_script("claim", "#1422", "frontend")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.read().startswith("#1422 frontend"))

    def test_only_one_of_many_simultaneous_claims_wins(self) -> None:
        """**見てから書く、では競合に負ける。** 同時に 16 本取りに来て、通るのは 1 本だけ。

        ただ並べて起こすだけでは、起動のずれの方が「見てから書くまで」の隙間より
        大きく、確かめてから書く実装でも通ってしまった（変異試験で実測）。
        印の行に入れる時刻を取る `date` を遅くして、全員がその隙間にいる状態を作る。
        排他な作成ならそれでも 1 本しか通らない。
        """
        slow = os.path.join(self.dir.name, "bin")
        os.mkdir(slow)
        real_date = shutil.which("date")
        with open(os.path.join(slow, "date"), "w") as f:
            f.write(f"#!/bin/sh\nsleep 0.5\nexec {real_date} \"$@\"\n")
        os.chmod(os.path.join(slow, "date"), 0o755)
        with ThreadPoolExecutor(max_workers=16) as ex:
            results = list(ex.map(lambda i: self.run_script("claim", f"s{i}", "x", path=slow), range(16)))
        winners = [i for i, r in enumerate(results) if r.returncode == 0]
        self.assertEqual(len(winners), 1, [r.returncode for r in results])
        self.assertTrue(self.read().startswith(f"s{winners[0]} x 開始"))
        self.assertEqual(len(self.read().splitlines()), 1)

    def test_owner_must_be_one_word(self) -> None:
        r = self.run_script("claim", "claude session", "x")
        self.assertEqual(r.returncode, 2)
        self.assertFalse(os.path.exists(self.marker))

    def test_works_when_piped_over_ssh(self) -> None:
        """サーバの作業ツリーに依存しない（手元から bash -s で流す）。"""
        r = self.run_script("claim", "#1426", "api=local-ff8b6fc6", via_stdin=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_script("claim", "#9999", "x", via_stdin=True)
        self.assertEqual(r.returncode, 3)
        self.assertTrue(self.read().startswith("#1426 "))

    # ── 足す ─────────────────────────────────────────

    def test_note_appends_and_never_truncates(self) -> None:
        """20:20Z の上書きは、追記のつもりの `>` だった。追記は既存の行を 1 文字も消さない。

        **印は持ち主のものを使う。** 以前はここで OTHERS（他人の印）に追記して
        0 を期待していたが、それは素材が 10-05 の事故の形だったからで、
        「他人でも追記できる」を意図した記述ではなかった（2026-11-19 の事故で
        そう読めることが分かったので、持ち主の印に直した）。他人の印を断ることは
        test_note_refuses_someone_elses_marker が測る。
        """
        self.write(MINE)
        r = self.run_script("note", "session-20261006", "api を 1.4.24 で焼き直し")
        self.assertEqual(r.returncode, 0, r.stderr)
        text = self.read()
        self.assertTrue(text.startswith(MINE), text)
        lines = text.splitlines()
        # 追記の行は**本文だけ**（期限を同じ行に混ぜると注記が読みにくくなる）。
        self.assertRegex(lines[-2], r"^\[追記 \S+ session-20261006\] api を 1.4.24 で焼き直し$")
        # **追記は生きている証拠**なので、期限も延びる。進捗を書いているセッションが
        # 「期限切れ」として消されるのはこの道具の目的に反する。
        self.assertRegex(lines[-1], r"^\[期限延長 \S+ session-20261006\] 期限 \d{4}-\d\d-\d\dT\d\d:\d\dZ$")

    def test_note_refuses_someone_elses_marker(self) -> None:
        """★**他人の印には追記しない。**（2026-11-19 の事故）

        あるセッションが自分の印（#2008、期限 08:22Z）の期限切れに気づかず
        `note` を打ち、**別のセッションの印（#2007、08:38Z 取得）に追記して期限を
        10:38Z → 10:51Z へ延ばした。**

        `note` は追記と同時に**期限を延ばす**ので、これは「掲示板に書く」では
        なく**他人の錠を延ばす**操作である。`renew` / `release` は 1 行目の
        先頭の語で持ち主を見分けて断っていたのに、同じことをする `note` だけが
        誰にでも開いていた。「追記は生きている証拠」は**持ち主が**生きている
        証拠のことで、第三者の追記はその証拠にならない。
        """
        self.write(OTHERS)
        r = self.run_script("note", "#2008", "反映済み")
        self.assertEqual(r.returncode, 3, r.stdout)
        # 持ち主の名前を出す（誰に聞けばいいかが分かること）。
        self.assertIn("mTLS", r.stderr)
        # ★**1 バイトも変わっていないこと。** 期限の文字列で測ると、期限は分までな
        # ので同じ分に起きた延長を見落とす（別の形で書いた試験が実際にそうなった）。
        self.assertEqual(self.read(), OTHERS)

    def test_note_without_a_marker_does_not_create_one(self) -> None:
        """追記で印を作らない（作るなら claim。持ち主のいない印ができる）。"""
        r = self.run_script("note", "#1", "x")
        self.assertEqual(r.returncode, 3)
        self.assertFalse(os.path.exists(self.marker))

    # ── 消す ─────────────────────────────────────────

    def test_release_removes_only_its_own_marker(self) -> None:
        self.assertEqual(self.run_script("claim", "#1422", "frontend").returncode, 0)
        self.assertEqual(self.run_script("release", "#1426").returncode, 3)
        self.assertTrue(os.path.exists(self.marker), "他人の印を消しました")
        self.assertEqual(self.run_script("release", "#1422").returncode, 0)
        self.assertFalse(os.path.exists(self.marker))

    def test_release_does_not_remove_a_handwritten_marker(self) -> None:
        """手で書かれた古い形の印（持ち主が先頭に無い）は、誰の名乗りでも消さない。"""
        self.write(OTHERS)
        for who in ("#1422", "session-20261006", "mTLS一斉切り替え"):
            self.assertEqual(self.run_script("release", who).returncode, 3, who)
        self.assertEqual(self.read(), OTHERS)

    def test_release_of_an_absent_marker_is_not_an_error(self) -> None:
        self.assertEqual(self.run_script("release", "#1422").returncode, 0)

    # ── 見る ─────────────────────────────────────────

    def test_show(self) -> None:
        self.assertEqual(self.run_script("show").stdout.strip(), "なし")
        self.write(OTHERS)
        out = self.run_script("show").stdout
        # 印の中身は**1 文字も変えず**に出す。
        self.assertTrue(out.startswith(OTHERS), out)
        # その下に状態を出す。OTHERS は期限を持たない古い形式なので「不明」。
        self.assertIn("状態: 不明", out)

    # ── 持ち主が消えた印 ──────────────────────
    #
    # 2026-10-05 と 10-06 に 2 日続けて、**印を外す前にセッションが終わった**。
    # 排他は取れても、残骸は残る。読む側からは「いま誰かが触っている」と
    # 見分けがつかず、別のセッションが 18〜36 時間待たされた。

    def test_expire_removes_an_expired_marker(self) -> None:
        """期限切れの印は消せる。**読む側が閾値を当て推量しなくてよくなる**のが要点。"""
        self.write("#1229 api を固定 開始 2026-10-05T19:28Z 期限 2026-10-05T21:28Z\n")
        r = self.run_script("expire")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.marker), "期限切れの印が残っています")

    def test_expire_refuses_a_marker_that_is_still_valid(self) -> None:
        """**ここが崩れると release の「持ち主しか消せない」が意味を失う。**"""
        self.assertEqual(self.run_script("claim", "#1229", "api を固定").returncode, 0)
        r = self.run_script("expire")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertTrue(os.path.exists(self.marker), "有効な印を消しました")
        self.assertIn("まだ有効", r.stderr)

    def test_expire_leaves_an_old_format_marker_alone(self) -> None:
        """期限を宣言していない印に勝手な閾値を当てない。

        **当て推量こそがこの道具の無くしたいもの**なので、閾値は呼ぶ人が明示する。
        OTHERS は 2026-10-05 に実在した、期限の無い印。
        """
        self.write(OTHERS)
        r = self.run_script("expire")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertTrue(os.path.exists(self.marker))
        self.assertIn("--older-than", r.stderr)

    def test_expire_older_than_needs_the_threshold_to_be_met(self) -> None:
        """明示した閾値に達していなければ消さない。"""
        self.write(OTHERS)
        r = self.run_script("expire", "--older-than", "24")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertTrue(os.path.exists(self.marker))

    def test_renew_extends_only_for_the_owner(self) -> None:
        self.assertEqual(self.run_script("claim", "#1229", "api を固定").returncode, 0)
        other = self.run_script("renew", "#9999")
        self.assertEqual(other.returncode, 3, other.stdout)
        self.assertNotIn("期限延長", self.read())
        mine = self.run_script("renew", "#1229")
        self.assertEqual(mine.returncode, 0, mine.stderr)
        self.assertIn("期限延長", self.read())

    # ── 道具を通さずに消された印 ──────────────────
    #
    # 2026-10-12 11:55:50Z、別のセッションが**期限内の印を `rm -f` で消した**。
    # 前日に「期限切れ」と見たまま、`grep -q "期限 2026-10-11T20:58Z"` で
    # 「延びていない」と確かめたつもりだった。renew は期限の行を足すだけなので、
    # 古い期限の文字列は残っていて grep は当たる。4 分前の renew を見落とした。

    def shadow(self) -> str:
        return self.marker + ".shadow"

    def renewed_marker_removed_like_20261012(self) -> None:
        """claim → renew → 古い期限を grep して当たったので rm、を再現する。"""
        self.assertEqual(self.run_script("claim", "#1453", "api を入れ替え").returncode, 0)
        old_deadline = self.read().split("期限 ")[1].strip()
        self.assertEqual(self.run_script("renew", "#1453").returncode, 0)
        # 消した側の確かめ方。延長の後も古い期限の文字列は残っている（これが罠）。
        self.assertIn("期限 " + old_deadline, self.read())
        os.remove(self.marker)

    def test_rm_of_a_valid_marker_does_not_free_the_lock(self) -> None:
        """**消しても錠が外れない。** 次の claim は断られ、消された印の中身が出る。"""
        self.renewed_marker_removed_like_20261012()
        r = self.run_script("claim", "claude-7b7dfbf1", "main を反映")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("道具を通さずに消されています", r.stderr)
        self.assertIn("#1453", r.stderr)
        self.assertFalse(os.path.exists(self.marker), "消された印の上に他人の印を取りました")

    def test_show_reports_a_valid_marker_removed_outside_the_tool(self) -> None:
        self.renewed_marker_removed_like_20261012()
        out = self.run_script("show").stdout
        self.assertNotEqual(out.strip(), "なし", "消された有効な印を「なし」と見せています")
        self.assertIn("有効な印が道具を通さずに消されています", out)
        self.assertIn("#1453 api を入れ替え", out)

    def test_owner_renew_restores_a_removed_marker(self) -> None:
        """持ち主は自分の印が消されたことに気づかなくても、renew / note で戻る。"""
        self.renewed_marker_removed_like_20261012()
        r = self.run_script("note", "#1453", "検証の続き")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("戻しました", r.stderr)
        self.assertTrue(self.read().startswith("#1453 api を入れ替え"))
        self.assertIn("検証の続き", self.read())
        self.assertTrue(os.path.samefile(self.marker, self.shadow()))

    def test_someone_elses_renew_does_not_restore(self) -> None:
        self.renewed_marker_removed_like_20261012()
        self.assertEqual(self.run_script("renew", "#9999").returncode, 3)
        self.assertFalse(os.path.exists(self.marker))

    def test_owner_release_clears_a_removed_marker(self) -> None:
        """持ち主が外せば、影も片付き、次の人が取れる。"""
        self.renewed_marker_removed_like_20261012()
        r = self.run_script("release", "#1453")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.shadow()))
        self.assertEqual(self.run_script("claim", "claude-7b7dfbf1", "main を反映").returncode, 0)

    def test_release_and_expire_leave_no_shadow(self) -> None:
        self.assertEqual(self.run_script("claim", "#1453", "a").returncode, 0)
        self.assertTrue(os.path.samefile(self.marker, self.shadow()), "claim が影を張っていません")
        self.assertEqual(self.run_script("release", "#1453").returncode, 0)
        self.assertFalse(os.path.exists(self.shadow()))
        self.assertEqual(self.run_script("claim", "#1453", "b").returncode, 0)
        with open(self.marker, "w", encoding="utf-8") as f:   # 同じ inode のまま期限切れにする
            f.write("#1453 b 開始 2026-10-05T19:28Z 期限 2026-10-05T21:28Z\n")
        self.assertEqual(self.run_script("expire").returncode, 0)
        self.assertFalse(os.path.exists(self.shadow()))

    def test_an_expired_removed_marker_does_not_block(self) -> None:
        """影が期限切れなら、claim は片付けて取る（止めておく理由が無い）。"""
        self.assertEqual(self.run_script("claim", "#1453", "a").returncode, 0)
        with open(self.marker, "w", encoding="utf-8") as f:
            f.write("#1453 a 開始 2026-10-05T19:28Z 期限 2026-10-05T21:28Z\n")
        os.remove(self.marker)
        self.assertEqual(self.run_script("show").stdout.splitlines()[0], "なし")
        r = self.run_script("claim", "#1470", "b")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.read().startswith("#1470 b"))

    def test_expire_judges_the_shadow_when_the_marker_was_removed(self) -> None:
        """見える印が消されていても、expire は影の期限で判断する（有効なら消さない）。"""
        self.renewed_marker_removed_like_20261012()
        r = self.run_script("expire")
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertTrue(os.path.exists(self.shadow()))

    def test_show_reports_a_marker_rewritten_outside_the_tool(self) -> None:
        """消してから `set -C; echo … >` で自分の印を書いた形（2026-10-12 の前段）。"""
        self.renewed_marker_removed_like_20261012()
        self.write("main@b59f5ee6 を api+ingestion に反映 claude-7b7dfbf1 2026-10-12T11:56Z\n")
        out = self.run_script("show").stdout
        self.assertIn("道具を通さずに作り直されています", out)
        self.assertIn("#1453 api を入れ替え", out)

    def test_ttl_argument_sets_the_deadline(self) -> None:
        """verify-ec2.sh は手元の環境変数を送らない。期限は引数で渡せること。"""
        import datetime
        r = self.run_script("--ttl", "240", "claim", "#1453", "a", via_stdin=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        line = self.read()
        start = datetime.datetime.strptime(line.split("開始 ")[1].split()[0], "%Y-%m-%dT%H:%MZ")
        end = datetime.datetime.strptime(line.split("期限 ")[1].split()[0], "%Y-%m-%dT%H:%MZ")
        self.assertEqual(end - start, datetime.timedelta(minutes=240))
        self.assertEqual(self.run_script("--ttl", "x", "renew", "#1453").returncode, 2)

    def test_launch_count_does_not_grow_with_the_marker_lines(self) -> None:
        """**起動回数は印の行数によらない**（検証 EC2 の自分の EDR の「短時間の大量プロセス生成」）。

        2026-12-16 07:16:26Z、`edr-change add` とこの道具の `release` を打っただけの 1 秒に
        100 件近いプロセスが立って振る舞いルールが鳴った（主因は edr-change の親の辿り。
        scripts/edr_change_test.py の「起動回数」）。この道具は 1 回あたり数本の定数で
        済んでいるが、renew / note のたびに行が足されるので、行ごとに外部コマンドを
        起動する形に変えると、長く持った印ほど 1 回の操作が重くなる。それを留める。
        """
        bindir = os.path.join(self.dir.name, "count-bin")
        os.mkdir(bindir)
        log = os.path.join(self.dir.name, "launches")
        for name in ("awk", "cat", "date", "grep", "head", "tail", "sed", "rm", "ln", "id"):
            real = shutil.which(name)
            if not real:
                continue
            with open(os.path.join(bindir, name), "w", newline="\n") as f:
                f.write(f'#!/bin/sh\necho {name} >>"{log}"\nexec {real} "$@"\n')
            os.chmod(os.path.join(bindir, name), 0o755)

        def count(*args: str) -> int:
            if os.path.exists(log):
                os.remove(log)
            r = self.run_script(*args, path=bindir)
            self.assertIn(r.returncode, (0, 3), r.stderr)
            with open(log) as f:
                return len(f.read().splitlines())

        got = {}
        for n in (1, 60):
            self.assertEqual(self.run_script("claim", "#x", "a").returncode, 0)
            for _ in range(n):
                self.assertEqual(self.run_script("renew", "#x").returncode, 0)
            got[n] = (count("show"), count("renew", "#x"), count("note", "#x", "b"),
                      count("claim", "#y", "c"), count("release", "#x"))
        self.assertEqual(got[1], got[60], "印の行数に比例して起動しています")
        self.assertLessEqual(max(got[60]), 15, got[60])

    def test_unknown_command_is_a_usage_error(self) -> None:
        self.assertEqual(self.run_script("overwrite", "x").returncode, 2)
        self.assertEqual(self.run_script().returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1 if "-q" in sys.argv else 2)
