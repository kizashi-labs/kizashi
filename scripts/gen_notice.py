#!/usr/bin/env python3
"""NOTICE を依存関係の実体から生成する。

なぜ手書きをやめるか
--------------------
NOTICE は手で書かれていて、実際の依存 530 件に対して 13 件しか載っていなかった。
数が足りないだけなら帰属表示の漏れで済むが、実害はそこではない。

2026-08-28 まで Windows エージェントは github.com/0xrawsec/golang-etw (GPLv3) を
静的リンクして配布していた。コピーレフトの依存を出荷物に含めていたにもかかわらず、
NOTICE には 1 行も載っていなかった。**手書きの一覧は「入っていないこと」を
証明できない。** 依存を足した人が NOTICE を更新しなければ、そこには何も現れない。

そこでこのスクリプトは 2 つのことをする:

1. 実際の依存から NOTICE を生成する（一覧の網羅性を人の記憶に依存させない）
2. 許諾型でないライセンスを見つけたら **失敗する**（一覧に載せて済ませない）

2 が本体である。1 だけなら「GPL の依存が NOTICE に正しく載る」だけで、
出荷してよいかの判断は誰もしないまま通る。

使い方
------
    python scripts/gen_notice.py            # NOTICE を書き換える
    python scripts/gen_notice.py --check    # 差分があれば非ゼロで終了 (CI 用)

依存の取り込み元
----------------
Go   : server/go.mod と agent/go.mod の require（直接・間接とも）。
       ライセンス本文はモジュールキャッシュ (go env GOMODCACHE) から読む。
npm  : frontend/package.json の dependencies から辿れる閉包のみ。
       devDependencies（テスト・リンタ・ビルドツール）は配布物に入らないので
       対象外。

どちらも取得できない環境では、そのセクションを黙って空にはせず失敗する。
空で通ると「依存が無い」と「見に行けなかった」が同じ見た目になる。
"""

import argparse
import json
import os
import re
import subprocess
import sys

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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HEADER = """KIZASHI EDR
Copyright (c) 2024-2026 camel. All rights reserved.

This product includes software developed by third parties.
The following is a summary of the open source components and their licenses.

このファイルは scripts/gen_notice.py が生成しています。手で編集しないでください
（次の生成で消えます）。依存を足したら `python scripts/gen_notice.py` を実行して
コミットしてください。
"""

FOOTER = "END OF NOTICE\n"

RULE = "-" * 80
BAR = "=" * 80

# 許諾型として受け入れるライセンス。ここに無いものは出荷物に入れない。
# 追加するときは「開示義務が無いこと」を確認してからにすること。
ALLOWED = {
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "0BSD",
    "Zlib",
    "Unlicense",
    "Python-2.0",
    "BlueOak-1.0.0",
    "CC0-1.0",
    "MIT-0",
    # CC-BY-4.0 はソフトウェアではなくデータセット (caniuse-lite のブラウザ対応表)
    # に付いている。求められるのは帰属表示だけで、ソース開示も派生物への
    # ライセンス継承も無い。NOTICE に載せることが条件を満たす行為そのもの。
    "CC-BY-4.0",
}

# 拒否するライセンス。見つけたら生成を失敗させる。
DENIED = {
    "AGPL-3.0",
    "GPL-2.0",
    "GPL-3.0",
    "LGPL-2.1",
    "LGPL-3.0",
    "MPL-2.0",
    "SSPL-1.0",
}

# node_modules には入るが**出荷物には入らない**パッケージ。
#
# NOTICE は出荷するものの帰属表示なので、入らないものを載せる筋合いは無い。
# ただし「入らない」は主張であって事実ではない。除去している側の記述が
# 消えれば、載っていないのに入っている状態になる。そこで各エントリに
# 「どこで除去しているか」を持たせ、その記述が実在することを毎回確認する
# (verify_not_shipped)。確認できなければ生成そのものを失敗させる。
#
# ここは「ライセンスを許す」仕組みではない。出荷しないという事実の記録である。
# 出荷するものにコピーレフトが混ざったときは、この表ではなくゲートで止まる。
NOT_SHIPPED = [
    {
        "prefixes": ("sharp", "@img/"),
        "why": "sharp のネイティブビルドは libvips 由来の LGPL-3.0 を含む。"
               "next/image は 1 箇所も使っておらず、next.config.js は "
               "images.unoptimized: true なので最適化経路は動かない。",
        "file": "frontend/Dockerfile",
        "marker": "rm -rf node_modules/sharp node_modules/@img",
    },
]


# ライセンス本文からの判定。順序が重要（AGPL は GPL より先に見る）。
TEXT_MARKERS = [
    ("AGPL-3.0", "GNU AFFERO GENERAL PUBLIC LICENSE"),
    ("LGPL-3.0", "GNU LESSER GENERAL PUBLIC LICENSE"),
    ("GPL-3.0", "GNU GENERAL PUBLIC LICENSE\n                       Version 3"),
    ("GPL-2.0", "GNU GENERAL PUBLIC LICENSE"),
    ("MPL-2.0", "Mozilla Public License"),
    ("Apache-2.0", "Apache License"),
    ("ISC", "Permission to use, copy, modify, and/or distribute"),
    ("MIT", "Permission is hereby granted, free of charge"),
    ("BSD-3-Clause", "Neither the name of"),
    ("BSD-2-Clause", "Redistribution and use in source and binary forms"),
    ("Unlicense", "This is free and unencumbered software released into the public domain"),
    ("0BSD", "Permission to use, copy, modify, and/or distribute this software for any"),
]

LICENSE_FILENAMES = [
    "LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md",
    "LICENSE-MIT", "LICENSE.MIT", "COPYING", "COPYING.md", "license",
    "License", "License.md", "LICENSE.APACHE2", "LICENSE-APACHE",
]


class Dep(object):
    """出荷物に含まれる第三者コンポーネント 1 件。"""

    def __init__(self, name, version, license_id, copyrights, url, text):
        self.name = name
        self.version = version
        self.license_id = license_id
        self.copyrights = copyrights
        self.url = url
        self.text = text

    def key(self):
        return (self.name.lower(), self.version)


# ─── ライセンスの判定 ────────────────────────────────────────────

def classify(text):
    """ライセンス本文から SPDX 識別子を推定する。判らなければ None。"""
    if not text:
        return None
    head = text[:4000]
    for spdx, marker in TEXT_MARKERS:
        if marker in head:
            return spdx
    return None


def extract_copyrights(text):
    """本文から Copyright 行を拾う。MIT/BSD はこの行の再掲が条件そのもの。

    ここは緩くすると壊れる。実際に踏んだ誤りが 2 つある:

      - 大文字小文字を無視していたため、BSD 本文の折り返し
        「copyright notice, this list of conditions and ...」を著作権者として
        拾っていた (golang.org/x/crypto)。行頭の Copyright は大文字である。
      - Apache-2.0 の本文には「Copyright [yyyy] [name of copyright owner]」
        という**記入例**が含まれる。これを拾うと、権利者の名前の代わりに
        プレースホルダが NOTICE に載る (google.golang.org/grpc)。

    どちらも「NOTICE に行が載っている」ので、目視では正しく見える。
    """
    if not text:
        return []
    out = []
    for line in text.splitlines():
        s = line.strip().rstrip(".")
        if len(s) >= 200:
            continue
        # 行頭が Copyright / (c) / © で始まるものだけ。大文字小文字は区別する。
        if not re.match(r"^(Copyright|COPYRIGHT|\(c\)|\(C\)|©)\b", s):
            continue
        # 記入例のプレースホルダは権利者ではない。
        if "[yyyy]" in s or "[name of copyright owner]" in s or "<year>" in s:
            continue
        # 本文の説明文（動詞が続くもの）を弾く。権利者行は年か固有名が来る。
        if re.match(r"^Copyright\s+(notice|and|License|holder|owner|in)\b", s):
            continue
        if s not in out:
            out.append(s)
        if len(out) >= 4:
            break
    return out


def read_license_file(directory):
    """ディレクトリ直下のライセンスファイルを読む。無ければ (None, None)。"""
    if not os.path.isdir(directory):
        return None, None
    try:
        entries = os.listdir(directory)
    except OSError:
        return None, None
    lowered = {e.lower(): e for e in entries}
    for cand in LICENSE_FILENAMES:
        actual = lowered.get(cand.lower())
        if actual:
            path = os.path.join(directory, actual)
            if os.path.isfile(path):
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        return fh.read(), actual
                except OSError:
                    return None, None
    return None, None


# ─── Go ──────────────────────────────────────────────────────────

def escape_module_path(mod):
    """モジュールキャッシュのパス表記。大文字は !小文字 に置換される。

    これを忘れると github.com/Azure/... のようなモジュールが「見つからない」
    扱いになり、ライセンス不明として静かに落ちる。
    """
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), mod)


def parse_go_mod(path):
    """go.mod の require から (module, version) を拾う。直接・間接の両方。"""
    mods = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if s.startswith("//") or not s:
                continue
            m = re.match(r"^([a-zA-Z0-9._~/-]+\.[a-zA-Z0-9._~/-]+)\s+(v[^\s/]+)", s)
            if m and not s.startswith(("module ", "go ", "replace ", "exclude ")):
                mods.append((m.group(1), m.group(2)))
    return mods


def gomodcache():
    try:
        out = subprocess.check_output(["go", "env", "GOMODCACHE"], cwd=ROOT)
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.decode("utf-8", "replace").strip() or None


def collect_go(cache, unresolved):
    deps = {}
    for mod_file in ("server/go.mod", "agent/go.mod"):
        path = os.path.join(ROOT, mod_file)
        if not os.path.isfile(path):
            continue
        for mod, ver in parse_go_mod(path):
            # リポジトリ内モジュール（replace で自分自身を指すもの）は第三者ではない。
            if mod.startswith("github.com/edr-platform/"):
                continue
            key = (mod, ver)
            if key in deps:
                continue
            directory = os.path.join(cache, escape_module_path(mod) + "@" + ver)
            text, _ = read_license_file(directory)
            spdx = classify(text)
            if spdx is None:
                unresolved.append("go: %s@%s" % (mod, ver))
                continue
            deps[key] = Dep(
                name=mod,
                version=ver,
                license_id=spdx,
                copyrights=extract_copyrights(text),
                url="https://" + mod.split("@")[0],
                text=text,
            )
    return list(deps.values())


# ─── npm ─────────────────────────────────────────────────────────

def iter_node_packages(node_modules):
    """node_modules 直下（スコープ付きを含む）の package.json を列挙する。"""
    if not os.path.isdir(node_modules):
        return
    for entry in sorted(os.listdir(node_modules)):
        if entry.startswith("."):
            continue
        path = os.path.join(node_modules, entry)
        if entry.startswith("@"):
            if not os.path.isdir(path):
                continue
            for sub in sorted(os.listdir(path)):
                pkg = os.path.join(path, sub, "package.json")
                if os.path.isfile(pkg):
                    yield os.path.join(path, sub), pkg
        else:
            pkg = os.path.join(path, "package.json")
            if os.path.isfile(pkg):
                yield path, pkg


def normalize_spdx(value):
    """package.json の license 値を、こちらの識別子に寄せる。

    OR 式 ("MIT OR Apache-2.0") は許諾型が 1 つでもあればそれを採る。
    受領者が選べる以上、許諾型の側で受け取れる。
    """
    if not value:
        return None
    v = value.strip().strip("()")
    if " OR " in v:
        parts = [normalize_spdx(p) for p in v.split(" OR ")]
        for p in parts:
            if p in ALLOWED:
                return p
        return next((p for p in parts if p), None)
    if " AND " in v:
        # AND は全部を満たす必要がある。したがって **1 つでも許諾型でない
        # 部分があれば、それを代表にする**。
        #
        # 以前はここで DENIED に一致するものだけを探し、見つからなければ
        # 先頭の部分を返していた。そのせいで
        # "Apache-2.0 AND LGPL-3.0-or-later" が Apache-2.0 として通っていた
        # (LGPL-3.0-or-later は DENIED の "LGPL-3.0" と文字列が一致しない)。
        # コピーレフトを見つけるための道具が、コピーレフトを見逃していた。
        parts = [normalize_spdx(p) for p in v.split(" AND ")]
        for p in parts:
            if p and p not in ALLOWED:
                return p
        return next((p for p in parts if p), None)
    aliases = {
        "APACHE-2.0": "Apache-2.0", "APACHE 2.0": "Apache-2.0",
        "BSD": "BSD-3-Clause", "BSD-3": "BSD-3-Clause", "BSD-2": "BSD-2-Clause",
        "MIT/X11": "MIT", "(MIT)": "MIT",
    }
    # "LGPL-3.0-or-later" / "GPL-2.0+" は基底の識別子と同じ義務を負う。
    # 接尾辞を残したままだと DENIED と文字列が一致せず、素通りする。
    v = re.sub(r"(?i)-or-later$|-only$|\+$", "", v)
    up = v.upper()
    if up in aliases:
        return aliases[up]
    for known in list(ALLOWED) + list(DENIED):
        if up == known.upper():
            return known
    return v


def resolve_package(node_modules, name):
    """node_modules 内のパッケージディレクトリを返す。無ければ None。"""
    directory = os.path.join(node_modules, *name.split("/"))
    pkg = os.path.join(directory, "package.json")
    return (directory, pkg) if os.path.isfile(pkg) else None


def production_closure(node_modules):
    """frontend/package.json の dependencies から辿れるものだけを集める。

    node_modules を丸ごと舐めてはいけない。そこには devDependencies —
    テスト・リンタ・ビルドツール — も入っており、それらは配布物に含まれない。
    NOTICE は「出荷するもの」の帰属表示であり、ビルドに使っただけのものを
    載せる筋合いは無い。実際 axe-core (MPL-2.0) や lightningcss (MPL-2.0) は
    dev 側で、丸ごと舐めると出荷していないコピーレフトでゲートが止まる。

    peerDependencies は入れない（利用側が用意する前提のもの）。
    optionalDependencies は入れる（実際にインストールされていれば同梱され得る）。
    """
    root_pkg = os.path.join(os.path.dirname(node_modules), "package.json")
    try:
        with open(root_pkg, "r", encoding="utf-8", errors="replace") as fh:
            root_meta = json.load(fh)
    except (OSError, ValueError):
        return []

    queue = sorted((root_meta.get("dependencies") or {}).keys())
    seen = set()
    found = []
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        hit = resolve_package(node_modules, name)
        if hit is None:
            continue
        directory, pkg_path = hit
        found.append((directory, pkg_path))
        try:
            with open(pkg_path, "r", encoding="utf-8", errors="replace") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            continue
        for field in ("dependencies", "optionalDependencies"):
            for child in (meta.get(field) or {}):
                if child not in seen:
                    queue.append(child)
    return sorted(found)


def platform_family(meta):
    """os/cpu が指定された native ビルドを、OS に依らない名前にまとめる。

    npm はプラットフォームごとに別パッケージを入れる (@img/sharp-win32-x64 /
    @img/sharp-linux-x64)。そのまま並べると **NOTICE が生成した OS によって
    変わり**、CI (Linux) と手元 (Windows) で --check が永久に一致しない。
    frontend/tests/lib が Windows だけ違う数字を出していたのと同じ形。

    スコープ名は全プラットフォームで共通なので、そこでまとめる。
    ライセンスは変種間で同一なので、まとめても情報は落ちない。
    """
    if not (meta.get("os") or meta.get("cpu")):
        return None
    name = meta.get("name") or ""
    scope = name.split("/")[0] if name.startswith("@") else name
    return scope + "/* (platform-specific native builds)"


def collect_npm(unresolved):
    node_modules = os.path.join(ROOT, "frontend", "node_modules")
    deps = {}
    for directory, pkg_path in production_closure(node_modules):
        try:
            with open(pkg_path, "r", encoding="utf-8", errors="replace") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            continue
        name = meta.get("name")
        if not name:
            continue
        # 出荷物に入らないものは載せない。まとめ名にする前に、実際の
        # パッケージ名で判定する (@img/sharp-win32-x64 のまま見る)。
        if not_shipped_reason(name):
            continue
        family = platform_family(meta)
        if family:
            name = family
        version = meta.get("version", "")
        raw = meta.get("license")
        if isinstance(raw, dict):
            raw = raw.get("type")
        if not raw and isinstance(meta.get("licenses"), list) and meta["licenses"]:
            first = meta["licenses"][0]
            raw = first.get("type") if isinstance(first, dict) else first

        text, _ = read_license_file(directory)
        spdx = normalize_spdx(raw) or classify(text)
        if spdx is None:
            unresolved.append("npm: %s@%s" % (name, version))
            continue

        repo = meta.get("repository")
        if isinstance(repo, dict):
            repo = repo.get("url", "")
        url = (repo or meta.get("homepage") or "")
        url = re.sub(r"^git\+|\.git$", "", url or "")
        # npm の repository は "vercel/next.js" のような短縮形も許す。
        # そのまま出すと NOTICE に URL でない文字列が並ぶ。
        if re.match(r"^[\w.-]+/[\w.-]+$", url):
            url = "https://github.com/" + url
        url = re.sub(r"^git://", "https://", url)

        deps[(name, version)] = Dep(name, version, spdx,
                                    extract_copyrights(text), url, text)
    return list(deps.values())


# ─── 出荷しないもの ──────────────────────────────────────────────

def not_shipped_reason(name):
    """出荷物に入らないパッケージなら、その理由を返す。入るなら None。"""
    for rule in NOT_SHIPPED:
        for prefix in rule["prefixes"]:
            # "@img/" のようにスコープで指定する形と、"sharp" のように
            # パッケージ名で指定する形の両方を受ける。後者は
            # "sharp-linux-x64" のような派生も拾う。
            if prefix.endswith("/"):
                if name.startswith(prefix):
                    return rule
            elif name == prefix or name.startswith(prefix + "-") or name.startswith(prefix + "/"):
                return rule
    return None


def verify_not_shipped(root):
    """NOT_SHIPPED の各エントリについて、除去している記述が実在するか確認する。

    ここを飛ばすと、Dockerfile から除去の行が消えても NOTICE は何も言わない。
    「載っていない＝入っていない」を保つのはこの確認だけである。
    """
    problems = []
    for rule in NOT_SHIPPED:
        path = os.path.join(root, *rule["file"].split("/"))
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                body = fh.read()
        except OSError:
            problems.append("%s が読めません" % rule["file"])
            continue
        if rule["marker"] not in body:
            problems.append(
                "%s に %r がありません。%s を出荷物から外している記述が消えています。"
                % (rule["file"], rule["marker"], "/".join(rule["prefixes"])))
    return problems


# ─── 出力 ────────────────────────────────────────────────────────

def render_entry(dep):
    lines = [RULE, "%s@%s" % (dep.name, dep.version), "License: " + dep.license_id]
    for c in dep.copyrights:
        lines.append(c)
    if dep.url:
        lines.append(dep.url)
    lines.append(RULE)
    return "\n".join(lines)


def render_section(title, deps):
    out = [BAR, title, BAR, ""]
    for dep in sorted(deps, key=lambda d: d.key()):
        out.append(render_entry(dep))
        out.append("")
    return "\n".join(out)


def render_full_texts(deps):
    """ライセンス種別ごとに本文を 1 つだけ収録する。

    MIT / BSD は本文が同一で、異なるのは Copyright 行だけ。その行は各
    エントリに載せてあるので、本文を依存の数だけ並べる意味は無い。
    どの依存から採った本文かは明記する（こちらで書き起こさない）。
    """
    by_license = {}
    for dep in sorted(deps, key=lambda d: d.key()):
        if dep.text and dep.license_id not in by_license:
            by_license[dep.license_id] = dep

    out = [BAR, "FULL LICENSE TEXTS", BAR, "",
           "ライセンス種別ごとに本文を 1 つ収録します。各コンポーネントの著作権",
           "表示は上のセクションに個別に記載しています。", ""]
    for spdx in sorted(by_license):
        rep = by_license[spdx]
        out.append(RULE)
        out.append("%s  (本文の出典: %s@%s)" % (spdx, rep.name, rep.version))
        out.append(RULE)
        out.append(rep.text.strip())
        out.append("")
    return "\n".join(out)


def header():
    """NOTICE の前書き。scripts/notice-preamble.txt があればそれを使う。

    公開版は依存のほかに SigmaHQ・MITRE ATT&CK の帰属表示が要る。本流には無い。
    """
    path = os.path.join(ROOT, "scripts", "notice-preamble.txt")
    if not os.path.isfile(path):
        return HEADER
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def build(deps_go, deps_npm):
    parts = [header(), ""]
    parts.append(render_section("BACKEND / AGENT DEPENDENCIES (Go)", deps_go))
    parts.append(render_section("FRONTEND DEPENDENCIES (npm)", deps_npm))
    parts.append(render_full_texts(deps_go + deps_npm))
    parts.append(FOOTER)
    return "\n".join(parts)


# ─── ゲート ──────────────────────────────────────────────────────

def check_licenses(deps):
    """許諾型でないものを列挙する。空でなければ生成を失敗させる。"""
    bad = []
    for dep in deps:
        if dep.license_id in DENIED or dep.license_id not in ALLOWED:
            bad.append(dep)
    return sorted(bad, key=lambda d: d.key())


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="書き換えずに、NOTICE が最新かどうかだけ判定する")
    args = ap.parse_args(argv)

    cache = gomodcache()
    if not cache or not os.path.isdir(cache):
        print("FATAL: GOMODCACHE を解決できません。`go mod download` を先に実行してください。",
              file=sys.stderr)
        print("       ここで空の一覧を出すと「依存が無い」と区別が付きません。",
              file=sys.stderr)
        return 2

    problems = verify_not_shipped(ROOT)
    if problems:
        print("FATAL: 出荷物から外しているはずの記述が見つかりません:", file=sys.stderr)
        for msg in problems:
            print("  " + msg, file=sys.stderr)
        print("  外していないものを NOTICE から落とすと、一覧が実態を表さなくなります。",
              file=sys.stderr)
        return 2

    unresolved = []
    deps_go = collect_go(cache, unresolved)
    deps_npm = collect_npm(unresolved)

    if not deps_go:
        print("FATAL: Go の依存が 1 件も解決できませんでした（キャッシュ未取得？）。",
              file=sys.stderr)
        return 2
    if not deps_npm:
        print("FATAL: frontend/node_modules が見つかりません。`npm install` が必要です。",
              file=sys.stderr)
        return 2

    if unresolved:
        print("FATAL: ライセンスを判定できない依存があります:", file=sys.stderr)
        for u in sorted(unresolved):
            print("  " + u, file=sys.stderr)
        print("  判定できないものを黙って除外すると、NOTICE は「載っていない＝無い」", file=sys.stderr)
        print("  を意味しなくなります。TEXT_MARKERS か LICENSE_FILENAMES を足してください。",
              file=sys.stderr)
        return 2

    bad = check_licenses(deps_go + deps_npm)
    if bad:
        print("FATAL: 許諾型でない依存が出荷物に入っています:", file=sys.stderr)
        for dep in bad:
            print("  %s@%s  %s" % (dep.name, dep.version, dep.license_id), file=sys.stderr)
        print("  置き換えるか、プロセス境界の外に出してください。", file=sys.stderr)
        print("  ALLOWED に足して黙らせないこと（それが golang-etw を 5 か月見逃した形です）。",
              file=sys.stderr)
        return 1

    content = build(deps_go, deps_npm)
    notice_path = os.path.join(ROOT, "NOTICE")

    if args.check:
        current = ""
        if os.path.isfile(notice_path):
            with open(notice_path, "r", encoding="utf-8", newline="") as fh:
                current = fh.read()
        if current != content:
            print("FATAL: NOTICE が依存の実態と一致しません。", file=sys.stderr)
            print("       `python scripts/gen_notice.py` を実行してコミットしてください。",
                  file=sys.stderr)
            return 1
        print("NOTICE は最新です (Go %d 件 / npm %d 件)" % (len(deps_go), len(deps_npm)))
        return 0

    with open(notice_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    print("NOTICE を生成しました (Go %d 件 / npm %d 件)" % (len(deps_go), len(deps_npm)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
