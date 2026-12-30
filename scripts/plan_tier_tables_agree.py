#!/usr/bin/env python3
"""プラン階層の対応表 3 枚が互いに合っていることを留める。

    python3 scripts/plan_tier_tables_agree.py

同じことを言う表が 3 枚ある。すべて手書き。

    planFeatures       server/internal/license/manager.go       実際に解放する機能
    requiredPlanFor    server/internal/middleware/plan_gate.go  402 で返す必要プラン
    featurePlanLabel   frontend/components/PlanGate.tsx         画面の案内文のプラン名

CLAUDE.md と PlanGate.tsx のコメントの両方が「同期を保て」と書いているが、
**書いてあるだけで誰も照合していなかった。**

実測 (2026-10-08): Professional 以上に新機能を 1 つ追加し、requiredPlanFor には
追加しない状態で、**既存テストは全部緑のままだった**。plan_gate_test.go は
テスト側の手書きリストを回すだけなので、新しい機能は検査対象に入らない。

その機能は requiredPlanFor の既定値に落ちて Enterprise を返す。Professional の
顧客に「Enterprise プランが必要です」と案内し、サーバは 402 を返し続ける。
**購読しても解放されない案内**で、課金に直結し、しかも黙っている。

見ること:

1. requiredPlanFor(f) が、planFeatures に f を含む最も安いプランと一致すること。
   列挙をやめて導出にするのが要点 —— 新機能が自動で検査対象になる。
2. featurePlanLabel[f] が requiredPlanFor(f) と一致すること。
3. ゲートされる機能（free に無いもの）にフロントの表示名があること。
   無いと後退値の Enterprise が出て、黙って誤った案内になる。

business / pro は階層の外なので**除外する**。pro は professional と中身も端末上限も
違う（ai_investigation と playbooks を欠き、100 対 999）。**意図的な別階層か事故かは
判断しない** —— コメントから設計意図を決めつけないため。決めたいなら旧名の
契約を別に書くこと。
"""

import pathlib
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

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANAGER = ROOT / "server" / "internal" / "license" / "manager.go"
GATE = ROOT / "server" / "internal" / "middleware" / "plan_gate.go"
PLANGATE = ROOT / "frontend" / "components" / "PlanGate.tsx"

LADDER = ["free", "lite", "starter", "professional", "enterprise"]
LEGACY = {"business", "pro"}

SQ = chr(39)
DQ = chr(34)
NL = chr(10)

def strip_comment(line):
    i = line.find("//")
    return line if i < 0 else line[:i]


def go_consts(text, prefix):
    """FeatureXxx = "yyy" の形を集める。正規表現は使わない。"""
    out = {}
    for raw in text.split(NL):
        line = strip_comment(raw).strip()
        if not line.startswith(prefix) or "=" not in line or line.count(DQ) < 2:
            continue
        name = line.split("=")[0].strip()
        if " " in name:
            continue
        out[name] = line.split(DQ)[1]
    return out


def go_map_of_lists(text, header):
    """map[string][]string{ ... } を {キー: [要素]} にする。"""
    i = text.find(header)
    if i < 0:
        return None
    body = text[i + len(header):]
    end = body.find(NL + "}")
    if end >= 0:
        body = body[:end]
    out = {}
    key = None
    for raw in body.split(NL):
        line = strip_comment(raw).strip()
        if not line:
            continue
        if key is None:
            if ":" not in line or "{" not in line:
                continue
            k = line.split(":")[0].strip().strip(DQ)
            rest = line[line.find("{") + 1:]
            if "}" in rest:
                items = rest[:rest.find("}")]
                out[k] = [s.strip() for s in items.split(",") if s.strip()]
            else:
                key = k
                out[k] = []
            continue
        if line.startswith("}"):
            key = None
            continue
        out[key].extend(s.strip() for s in line.split(",") if s.strip())
    return out


def go_map_of_bools(text, header):
    """map[string]bool{ license.FeatureA: true, ... } のキーを集める。"""
    i = text.find(header)
    if i < 0:
        return None
    body = text[i + len(header):]
    end = body.find("}")
    if end >= 0:
        body = body[:end]
    keys = []
    for raw in body.split(NL):
        line = strip_comment(raw).strip()
        if ":" not in line:
            continue
        name = line.split(":")[0].strip()
        if name.startswith("license."):
            name = name[len("license."):]
        keys.append(name)
    return keys

def ts_record(text, header):
    """const featurePlanLabel: Record<...> = { reports: Lite, ... } を読む。"""
    i = text.find(header)
    if i < 0:
        return None
    body = text[i + len(header):]
    end = body.find(NL + "}")
    if end >= 0:
        body = body[:end]
    out = {}
    for raw in body.split(NL):
        line = strip_comment(raw).strip()
        if ":" not in line or SQ not in line:
            continue
        out[line.split(":")[0].strip()] = line.split(SQ)[1]
    return out


def parse_tables(mgr, gate, tsx):
    features = go_consts(mgr, "Feature")
    plans = go_consts(mgr, "Plan")
    raw_sets = go_map_of_lists(mgr, "planFeatures = map[string][]string{")
    lite = go_map_of_bools(gate, "liteFeatures := map[string]bool{")
    starter = go_map_of_bools(gate, "starterFeatures := map[string]bool{")
    pro = go_map_of_bools(gate, "professionalFeatures := map[string]bool{")
    labels = ts_record(tsx, "const featurePlanLabel: Record<string, string> = {")

    # **走査が空を掘んでいないかを先に見る。** 0 件を「一致」と読むのが
    # この種の検査のいちばん多い壊れ方。
    problems = []
    if len(features) < 15:
        problems.append("Feature 定数が %d 件しか拾えない。**走査が壊れている**" % len(features))
    if not raw_sets:
        problems.append("planFeatures を読めない")
    if lite is None or starter is None or pro is None:
        problems.append("requiredPlanFor の 3 つの map を読めない")
    if not labels:
        problems.append("featurePlanLabel を読めない")
    if problems:
        return None, None, None, problems

    def val(name):
        return features.get(name, name)

    sets = {}
    for k, items in raw_sets.items():
        plan = plans.get(k, k)
        sets[plan] = set(val(x) for x in items)

    required = {}
    for n in lite:
        required[val(n)] = "lite"
    for n in starter:
        required[val(n)] = "starter"
    for n in pro:
        required[val(n)] = "professional"

    return sets, required, labels, problems


def read_tables():
    return parse_tables(MANAGER.read_text(encoding="utf-8"),
                        GATE.read_text(encoding="utf-8"),
                        PLANGATE.read_text(encoding="utf-8"))

def check(sets, required, labels):
    problems = []
    ladder = [p for p in LADDER if p in sets]
    if len(ladder) < 4:
        problems.append("階層のプランが %d しか読めない: %s" % (len(ladder), ladder))
        return problems

    free = sets.get("free", set())
    top = sets.get("enterprise", set())

    # 1. requiredPlanFor が、含む最も安いプランと一致すること。
    for f in sorted(top):
        lowest = None
        for p in ladder:
            if f in sets[p]:
                lowest = p
                break
        if lowest is None:
            continue
        if lowest == "free":
            if f in required:
                problems.append("%s は free に含まれるのに requiredPlanFor が %s を返す"
                                % (f, required[f]))
            continue
        got = required.get(f, "enterprise")
        if got != lowest:
            problems.append(
                "%s: planFeatures では %s から解放されるのに、requiredPlanFor は %s を返す。"
                "**購読しても解放されない案内になる**" % (f, lowest, got))

    # 2. 画面の案内がサーバの必要プランと一致すること。
    for f, label in sorted(labels.items()):
        want = required.get(f, "enterprise")
        if label.lower() != want:
            problems.append(
                "%s: 画面は %s と案内するが、サーバの必要プランは %s"
                % (f, label, want))

    # 3. ゲートされる機能には案内の表示名があること。
    for f in sorted(top - free):
        if f not in labels:
            problems.append(
                "%s: ゲートされるのに featurePlanLabel に無い。"
                "後退値の Enterprise が黙って出る" % f)

    return problems


def main():
    sets, required, labels, problems = read_tables()
    if not problems:
        problems = check(sets, required, labels)
    if problems:
        print("プラン階層の表が食い違っています:")
        for p in problems:
            print("  - " + p)
        return 1
    print("プラン階層の表 3 枚は一致しています")
    return 0


if __name__ == "__main__":
    sys.exit(main())
