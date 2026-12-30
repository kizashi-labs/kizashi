#!/usr/bin/env python3
"""配布バイナリ **そのもの** を測る。宣言ではなく出荷物を見る。

    python3 scripts/check_shipped_binaries.py
    python3 scripts/check_shipped_binaries.py --downloads downloads --ref origin/main

## なぜ要るか

`scripts/gen_notice.py` が読んでいるのは go.mod / package.json ——
**「何を要求しているか」という宣言**である。出荷しているファイルの中身では
ない。両者はふつう一致するが、一致しなくなる経路が実際にあった。

2026-09-01 の実害:

  PR #891 が GPLv3 の golang-etw を除去してマージされ、
  agent-windows-prevention.yml はそのマージコミットでビルドに成功していた。
  ところが 14:33 UTC の `ci: update agent binaries [skip ci]` が
  downloads/edr-agent-windows-amd64-prevention.exe を **#891 以前のビルド
  (vcs.revision=f71fcf66)** へ巻き戻し、**GPLv3 の golang-etw@v1.6.2 /
  golang-utils@v1.3.1 を含むバイナリが配布され続けていた。**

  go.mod からは golang-etw が消えているので gen_notice.py は緑。
  git も競合を検出しない。外形は「成功した ci コミット」だけだった。

`go version -m` はリンカがバイナリに埋めた build info を読む。つまり
**実際に配られている物**から、それが何のリビジョンで、どの第三者モジュールを
含んでいるかを直接読み出せる。ここで見るのはその 2 つだけ:

  1. 鮮度  —— vcs.revision が main の HEAD からどれだけ離れているか
  2. 許諾  —— 埋め込まれた第三者モジュールが許諾型だけか

## 終了コード

    0  問題なし（--warn-days 超えの警告は出るが 0）
    1  違反がある（コピーレフト混入 / --fail-days 超え / build info 欠落）
    2  測れていない（go が無い / モジュールキャッシュ未取得 / 0 件走査）

**2 を 0 と混ぜないこと。** 「1 件も走査できなかった」は「問題なし」では
ない —— それが今回の見逃しと同じ形（検査があるという安心だけが残る）になる。
"""
from __future__ import annotations

import argparse
import datetime
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

# 判定表は gen_notice.py が唯一の持ち主。ここへ書き写すと、片方だけ更新された
# ときに「NOTICE は通るのに出荷物検査は落ちる」（またはその逆）が起きる。
from gen_notice import (  # noqa: E402
    ALLOWED,
    DENIED,
    classify,
    escape_module_path,
    gomodcache,
    read_license_file,
)

# **手元（Windows の cp932）でも読める形で出す。** 既定のままだと日本語の
# 書き出しで UnicodeEncodeError になり、**検査の中身ではなく環境のせいで落ちる**
# （通ったのに非ゼロで終わるので「手元で回したら赤だった」と読めてしまう）。
#
# ★**共通モジュールに出せない。** CI は `python3 -I` で流すので、兄弟モジュールの
#   import が通らない（`-I` は `-P` を含む。実測 2026-11-16: ModuleNotFoundError）。
#   この 6 行の重複はそのための形である。まとめないこと。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

# 配布ディレクトリに同居する非バイナリ。
SIDECAR_SUFFIXES = (".sha256", ".sig", ".json", ".md", ".txt", ".asc")


def parse_build_info(text):
    """`go version -m` の出力を (build辞書, [(mod, ver), ...]) にする。

    Go のバイナリでなければ (None, None)。**ここだけ純関数にしてある** ——
    判定の中身は go を持たない環境でも試験できる必要がある
    (scripts/check_shipped_binaries_test.py)。
    """
    if "\tdep\t" not in text and "\tmod\t" not in text:
        return None, None

    build = {}
    deps = []
    pending_replaced = False
    for line in text.splitlines():
        f = line.split("\t")
        if len(f) < 2:
            continue
        kind = f[1]
        if kind == "build" and len(f) >= 3:
            k, _, v = f[2].partition("=")
            build[k] = v
        elif kind == "dep" and len(f) >= 4:
            # replace 先があるときは次行が "=> mod ver h1:..." になる。
            # 出荷物に入っているのは置換**先**なので、dep 側は差し替える。
            deps.append((f[2], f[3]))
            pending_replaced = True
        elif kind == "=>" and len(f) >= 3:
            if pending_replaced and deps:
                deps.pop()
            # ローカル置換（../proto/gen/go など）はリポジトリ内のソース。
            # モジュールキャッシュに実体が無いので、第三者として数えると
            # 「ライセンス判定不能」で毎回落ちる。
            if not f[2].startswith(("./", "../", "/")):
                deps.append((f[2], f[3] if len(f) >= 4 else "(devel)"))
            pending_replaced = False
        else:
            pending_replaced = False
    return build, deps


def go_build_info(path):
    """配布物 1 件の build info を読む。go が無ければ (None, None)。"""
    try:
        out = subprocess.run(
            ["go", "version", "-m", path],
            capture_output=True, timeout=180,
        )
    except OSError:
        return None, None
    return parse_build_info(out.stdout.decode("utf-8", "replace"))


def git(args, cwd=ROOT):
    p = subprocess.run(["git"] + args, cwd=cwd, capture_output=True)
    return p.returncode, p.stdout.decode("utf-8", "replace").strip()


def main(argv=None):
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--downloads", default=os.path.join(ROOT, "downloads"),
                    help="配布ディレクトリ（既定: downloads/）")
    ap.add_argument("--ref", default="origin/main",
                    help="鮮度を測る基準（既定: origin/main、解決できなければ HEAD）")
    ap.add_argument("--warn-days", type=int, default=14,
                    help="この日数を超えたら警告する（既定: 14）")
    ap.add_argument("--fail-days", type=int, default=60,
                    help="この日数を超えたら失敗する（既定: 60）")
    ap.add_argument("--warn-behind", type=int, default=100,
                    help="main の HEAD からこのコミット数を超えて離れたら警告する"
                         "（既定: 100。失敗はさせない —— 手動 dispatch のビルドは"
                         "正常に何十コミットも離れる）")
    ap.add_argument("--skip-licenses", action="store_true",
                    help="鮮度だけ見る（モジュールキャッシュが無いとき）")
    ap.add_argument("--no-fetch", action="store_true",
                    help="キャッシュに無いモジュールを取りに行かない（閉域用）")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.downloads):
        print("FATAL: 配布ディレクトリがありません: %s" % args.downloads, file=sys.stderr)
        return 2

    ref = args.ref
    if git(["rev-parse", "--verify", "--quiet", ref + "^{commit}"])[0] != 0:
        ref = "HEAD"
    rc, head = git(["rev-parse", ref])
    if rc != 0:
        print("FATAL: 基準リビジョンを解決できません (%s)" % args.ref, file=sys.stderr)
        return 2
    print("基準: %s = %s" % (ref, head[:8]))

    names = sorted(
        n for n in os.listdir(args.downloads)
        if not n.startswith(".")
        and not n.endswith(SIDECAR_SUFFIXES)
        and os.path.isfile(os.path.join(args.downloads, n))
    )
    if not names:
        print("FATAL: 配布物が 1 件もありません。0 件は検査になっていません。",
              file=sys.stderr)
        return 2

    now = datetime.datetime.now(datetime.timezone.utc)
    mods = {}          # (mod, ver) -> {バイナリ名}
    rows = []
    problems = []
    warnings = []
    scanned = 0

    for name in names:
        path = os.path.join(args.downloads, name)
        build, deps = go_build_info(path)
        if build is None:
            problems.append("%s: Go のバイナリとして読めません（build info が無い）。"
                            "配布ディレクトリに素性の分からないファイルを置かないこと"
                            % name)
            rows.append((name, "?", "?", "?"))
            continue
        scanned += 1
        for key in deps:
            if key[0].startswith("github.com/edr-platform/"):
                continue
            mods.setdefault(key, set()).add(name)

        rev = build.get("vcs.revision", "")
        vtime = build.get("vcs.time", "")
        # 落とさず警告にとどめる。Linux 版は同じジョブの中で vmlinux.h と
        # bpf2go の .o を再生成してからビルドするので、**正常な経路でも必ず
        # dirty になる。** ここを失敗にすると常時赤になり、鳴りっぱなしの
        # 検査は消される。差分が「意図した再生成」かどうかは build info からは
        # 分からないので、判断できる情報として出すだけにする。
        if build.get("vcs.modified") == "true":
            warnings.append("%s: 作業ツリーが汚れた状態でビルドされています "
                            "(vcs.modified=true)。ソースだけからは中身を再現できません"
                            % name)

        behind = "?"
        if not rev:
            problems.append("%s: vcs.revision が埋まっていません。"
                            "どのソースから焼かれたか測れません" % name)
        elif git(["cat-file", "-e", rev + "^{commit}"])[0] != 0:
            warnings.append("%s: リビジョン %s がこのクローンにありません"
                            "（浅いクローン？ fetch-depth: 0 が要ります）"
                            % (name, rev[:8]))
        else:
            rc, out = git(["rev-list", "--count", rev + ".." + head])
            if rc == 0:
                behind = out
                if out.isdigit() and int(out) > args.warn_behind:
                    warnings.append("%s: main の HEAD から %s コミット遅れています "
                                    "(%s)" % (name, out, rev[:8]))

        age = "?"
        if vtime:
            try:
                t = datetime.datetime.fromisoformat(vtime.replace("Z", "+00:00"))
                days = (now - t).days
                age = "%dd" % days
                if days > args.fail_days:
                    problems.append(
                        "%s: %d 日前 (%s) のビルドです。閾値 %d 日を超えています。"
                        "再ビルド経路が壊れているか、もう配る必要のない成果物です"
                        % (name, days, vtime, args.fail_days))
                elif days > args.warn_days:
                    warnings.append("%s: %d 日前 (%s) のビルドです" % (name, days, vtime))
            except ValueError:
                warnings.append("%s: vcs.time を読めません (%r)" % (name, vtime))

        rows.append((name, (rev or "-")[:8], behind, age))

    print()
    print("%-42s %-10s %8s %6s" % ("配布物", "revision", "behind", "age"))
    for name, rev, behind, age in rows:
        print("%-42s %-10s %8s %6s" % (name, rev, behind, age))
    print()
    print("走査できた Go バイナリ: %d / %d 件" % (scanned, len(names)))
    if scanned == 0:
        print("FATAL: 1 件も走査できていません。go が無い可能性があります。",
              file=sys.stderr)
        return 2

    # ── 埋め込まれた第三者モジュールのライセンス ──────────────────
    if not args.skip_licenses:
        cache = gomodcache()
        if not cache or not os.path.isdir(cache):
            print("FATAL: GOMODCACHE を解決できません。"
                  "`cd agent && go mod download` を先に実行してください。", file=sys.stderr)
            print("       ここで空の一覧を出すと「第三者依存が無い」と区別が付きません。",
                  file=sys.stderr)
            return 2
        if not mods:
            print("FATAL: 第三者モジュールが 1 件も読めていません。"
                  "0 件は「混入していない」ではありません。", file=sys.stderr)
            return 2

        bad, unknown = [], []
        for (mod, ver) in sorted(mods):
            directory = os.path.join(cache, escape_module_path(mod) + "@" + ver)
            # **キャッシュに無いのが普通の状態である。** ここで見ているのは
            # 出荷物に埋まっているモジュールで、go.mod からはすでに消えている
            # ことがある —— それが 2026-09-01 の golang-etw そのもの。
            # `go mod download` は module@version を直接取れるので、
            # go.mod を経由せずに本文だけ引く。
            if not os.path.isdir(directory) and not args.no_fetch:
                subprocess.run(["go", "mod", "download", "%s@%s" % (mod, ver)],
                               cwd=ROOT, capture_output=True, timeout=300)
            text, _ = read_license_file(directory)
            spdx = classify(text)
            if spdx is None:
                unknown.append((mod, ver))
            elif spdx in DENIED or spdx not in ALLOWED:
                bad.append((mod, ver, spdx))

        print("埋め込まれていた第三者モジュール: %d 件" % len(mods))
        if unknown:
            print("FATAL: ライセンスを判定できないモジュールがあります:", file=sys.stderr)
            for mod, ver in unknown:
                print("  %s@%s  (%s)"
                      % (mod, ver, ", ".join(sorted(mods[(mod, ver)]))), file=sys.stderr)
            print("  判定できないものを黙って除外すると、この検査は"
                  "「載っていない＝無い」を意味しなくなります。", file=sys.stderr)
            print("  取得できていないか、gen_notice.py の TEXT_MARKERS /"
                  " LICENSE_FILENAMES に無い形式です。", file=sys.stderr)
            return 2
        if bad:
            print("FATAL: 許諾型でないモジュールが **出荷物そのもの** に入っています:",
                  file=sys.stderr)
            for mod, ver, spdx in bad:
                print("  %s  %s@%s  → %s"
                      % (spdx, mod, ver, ", ".join(sorted(mods[(mod, ver)]))),
                      file=sys.stderr)
            print("  go.mod から消えていても、古いバイナリが残っていれば配布は続きます。",
                  file=sys.stderr)
            print("  該当のバイナリを焼き直して downloads/ を更新してください。",
                  file=sys.stderr)
            problems.append("コピーレフトのモジュールが配布バイナリに入っています")
        else:
            print("コピーレフト: 0 件")

    print()
    for w in warnings:
        print("::warning::%s" % w)
    if problems:
        print()
        for p in problems:
            print("::error::%s" % p)
        return 1
    print("配布バイナリの鮮度・ライセンスとも問題なし")
    return 0


if __name__ == "__main__":
    sys.exit(main())
