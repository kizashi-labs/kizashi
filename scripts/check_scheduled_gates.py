#!/usr/bin/env python3
"""定期実行のゲートが「緑になっているか」を見る。

**赤い定期実行は、誰も見ていなければ無いのと同じである。**

実測 2026-11-09 に、同じ型の放置を 2 件まとめて見つけた。

    integration.yml     11-04〜11-08 の 5 晩連続で失敗（#1682 が文面を変え、
                        E2E の文字列照合が外れていた。#1805 で直した）
    gitleaks-full.yml   11-02 以降 7 晩、一度も緑が無い。うち 4 晩は 20 分の
                        上限に当たって **cancelled**（＝判定すら出ていない）

**どちらも PR では走らない検査である。** PR の緑だけを見ていると、夜に
しか走らないものが壊れたことに気づく機会が無い。`gitleaks-full` は
`.gitleaks.toml` の allowlist を変えたときに過去の埋め込みが現れる唯一の
経路（CLAUDE.md「When you narrow that allowlist, measure the history too」）
なので、これが黙ると**秘密情報ゲートの半分が消える**。

## なぜ「失敗の通知」では足りないか

GitHub は定期実行が失敗するとリポジトリの持ち主にメールを送る。しかし

- **`cancelled` は失敗ではない**ので送られない。上限に当たった 4 晩は
  通知が無く、画面上も「誰かが止めた」ように見える
- 予算ブロック中の `steps=0` も失敗として送られるため、**本物の赤と
  区別がつかず**、やがて読まれなくなる（[[issue_budget_block_hides_real_red]]）

だから「**最後に緑になってからの経過時間**」で測る。結末の種類に関わらず、
緑が出ていなければ赤にする。

## 一覧を持たない

見張る対象を手で並べると、**新しく足した定期実行が見張られない**。
`.github/workflows/*.yml` の `schedule:` を走査して対象を決め、cron から
想定間隔を出す。上限は想定間隔の 2 倍 + 余裕 —— 1 回の取りこぼしは許し、
2 回続いたら赤にする。

## 見つからないことを緑と読まない

run が 1 件も無い定期実行は、**無効化されたか、名前が変わって一度も
走っていない**。どちらも「確かめられていない」ので赤にする
（[[feedback_absence_of_series_is_not_health]]）。

入力は `gh run list` が返す run の一覧（ワークフローのファイル名 → 一覧）。
ネットワークを触らないので、試験からそのまま呼べる。
"""
import json
import os
import re
import sys
from datetime import datetime, timezone

# **手元（Windows の cp932）でも読める形で出す。** 既定のままだと日本語の
# 書き出しで UnicodeEncodeError になり、検査の中身ではなく環境のせいで落ちる。
for _s in (sys.stdout, sys.stderr):
    try:
        # ★`newline="\n"` を外さない。手元（Windows）では既定で `\r\n` に
        # なり、`--list` を `while read -r wf` で読む側に `\r` が付く。
        # 実測 2026-11-09: `gh` が実在する agent-os-tests.yml を
        # `could not find any workflows named agent-os-tests.yml` と返し、
        # **「取得できなかった」ではなく「存在しない」ように見えた**。
        _s.reconfigure(encoding="utf-8", newline="\n")
    except (AttributeError, ValueError):
        pass

WORKFLOW_DIR = ".github/workflows"

# 想定間隔の何倍まで緑が無くてよいか。1 回の取りこぼし（一過性の通信、
# ランナーの空き待ち）は許し、2 回続いたら赤にする。
SLACK_FACTOR = 2.0
# ランナーの待ちと実行時間ぶんの余裕。毎時のものを 2 時間ちょうどで測ると、
# 実行に 20 分かかるものが常に境界をまたぐ。
SLACK_HOURS = 6.0

# 見張らないもの。**理由を書けないものは除外しない。**
SKIP = {
    # 配備は tag push と手動だけで、cron を持たない（念のため）。
    "docker.yml": "定期実行ではない",
    # ★自分自身。走っていること自体が証拠であり、最初の実行では自分の緑が
    # まだ無いので、除かないと必ず赤になる。**その代わり、これが止まった
    # ことには誰も気づかない** —— heartbeat.yml と同じ性質で、見張りの
    # 見張りは置いていない。
    "scheduled-gates.yml": "自分自身（見張りの見張りは無い）",
}


def cron_interval_hours(expr):
    """cron 式から想定間隔（時間）を出す。分からなければ None。

    **厳密な cron の解釈はしない。** 必要なのは「毎時か、日次か、週次か」
    だけなので、どのフィールドが絞られているかで分類する。

    曜日が絞られていれば週次（168h）、日が絞られていれば月次（720h）、
    時が絞られていれば日次（24h）、どれも `*` なら毎時（1h）。
    `*/N` の刻みは分と時のときだけ見る。
    """
    fields = expr.split()
    if len(fields) != 5:
        return None
    minute, hour, dom, month, dow = fields

    if dow != "*":
        # 曜日を複数挙げていれば、その本数で割る（'1,4' なら週 2 回）。
        n = len([d for d in dow.split(",") if d.strip()])
        return 168.0 / max(n, 1)
    if dom != "*":
        return 720.0
    if hour != "*":
        m = re.fullmatch(r"\*/(\d+)", hour)
        if m and int(m.group(1)) > 0:
            return float(m.group(1))
        n = len([h for h in hour.split(",") if h.strip()])
        return 24.0 / max(n, 1)
    m = re.fullmatch(r"\*/(\d+)", minute)
    if m and int(m.group(1)) > 0:
        return max(int(m.group(1)) / 60.0, 1 / 60.0)
    return 1.0


def scheduled_workflows(root="."):
    """`schedule:` を持つワークフローを {ファイル名: 想定間隔} で返す。

    **yaml を入れずに読む。** この検査は軽量ランナーでも走るので、
    依存を増やさない。`on:` の下の `schedule:` に続く `- cron: '…'` を拾う。
    """
    out = {}
    d = os.path.join(root, WORKFLOW_DIR)
    if not os.path.isdir(d):
        return out
    for name in sorted(os.listdir(d)):
        if not name.endswith((".yml", ".yaml")):
            continue
        if name in SKIP:
            continue
        with open(os.path.join(d, name), encoding="utf-8") as fh:
            body = fh.read()
        crons = re.findall(r"^\s*-\s*cron:\s*['\"]([^'\"]+)['\"]", body, re.M)
        if not crons:
            continue
        hours = [h for h in (cron_interval_hours(c) for c in crons) if h]
        if hours:
            out[name] = min(hours)
    return out


def limit_hours(interval_hours):
    """緑が無くてよい上限（時間）。"""
    return interval_hours * SLACK_FACTOR + SLACK_HOURS


def last_success(runs, now):
    """最後に緑になってからの経過時間（時間）と、その run を返す。

    緑が 1 件も無ければ (None, None)。
    """
    best = None
    best_age = None
    for r in runs or []:
        if r.get("conclusion") != "success":
            continue
        created = r.get("createdAt") or r.get("created_at")
        if not created:
            continue
        t = datetime.fromisoformat(created.replace("Z", "+00:00"))
        age = (now - t).total_seconds() / 3600
        if best_age is None or age < best_age:
            best_age, best = age, r
    return best_age, best


def recent_outcomes(runs, n=4):
    """直近の結末を「日付 結末」で並べる。手当ての種類を読む人に渡す。

    **`steps` が 0 の失敗は予算ブロック**で、中身とは無関係である
    （[[project_ci_billing_block]]）。ここでは結末だけを出し、判断は読む人に
    任せる —— 一覧に steps は入っていないので、推測で言い換えない。
    """
    out = []
    for r in (runs or [])[:n]:
        created = (r.get("createdAt") or r.get("created_at") or "?")[:10]
        out.append(f"{created} {r.get('conclusion') or r.get('status') or '?'}")
    return out


def check_one(name, interval_hours, runs, now):
    """1 本ぶんの (終了コード, 表示する行) を返す。

    終了コード 2 は「確かめられなかった」。**0 件と読み違えないこと。**
    """
    lim = limit_hours(interval_hours)
    if runs is None:
        return 2, [f"  {name}: 一覧を取得できませんでした。確かめられていません"]
    if not runs:
        return 1, [
            f"  {name}: run が 1 件もありません（想定間隔 {interval_hours:g}h）",
            f"::error title={name} は一度も走っていません::"
            f"`schedule:` があるのに run が 1 件もありません。"
            f"無効化されているか、ファイル名が変わって別物として扱われています。"
            f"**見つからないことは緑ではありません**",
        ]

    age, run = last_success(runs, now)
    if age is None:
        return 1, [
            f"  {name}: 緑が 1 件もありません（直近 {len(runs)} 件: "
            f"{', '.join(recent_outcomes(runs))}）",
            f"::error title={name} に緑がありません::"
            f"取得した直近 {len(runs)} 件に success が 1 件もありません"
            f"（{', '.join(recent_outcomes(runs))}）。"
            f"**`cancelled` は失敗通知が飛びません** —— 上限に当たって判定が"
            f"出ていない可能性があります",
        ]
    if age <= lim:
        return 0, [f"  {name}: 最後の緑 {age:.0f}h 前（上限 {lim:.0f}h）"]
    return 1, [
        f"  {name}: 最後の緑 {age:.0f}h 前（上限 {lim:.0f}h）",
        f"::error title={name} が {age / 24:.0f} 日間緑になっていません::"
        f"最後の success は {age:.0f} 時間前です"
        f"（上限 {lim:.0f}h ＝ 想定間隔 {interval_hours:g}h の {SLACK_FACTOR:g} 倍"
        f"＋{SLACK_HOURS:g}h）。直近: {', '.join(recent_outcomes(runs))}",
    ]


def check(payload, root, now):
    """(終了コード, 表示する行) を返す。"""
    if not isinstance(payload, dict):
        return 2, ["run の一覧を読めませんでした（期待した形ではありません）。"
                   "確かめられていません"]

    wanted = scheduled_workflows(root)
    if not wanted:
        return 2, [f"{WORKFLOW_DIR} に `schedule:` を持つワークフローが"
                   "見つかりません。走査が効いていません"]

    lines = [f"`schedule:` を持つワークフロー {len(wanted)} 本を見ます"]
    worst = 0
    reds = []
    for name in sorted(wanted):
        code, out = check_one(name, wanted[name], payload.get(name), now)
        lines.extend(out)
        worst = max(worst, code)
        if code:
            reds.append(name)

    if worst:
        lines.append("")
        lines.append("**予算ブロック中は定期実行が 1 本も走らないので、"
                     "全部が同時に古くなります。**")
        lines.append("同時に複数出たときは、まず Actions の使用量を見てください"
                     "（run が `steps=0` なら予算ブロックで、中身とは無関係）。")
    return worst, lines


def load_runs_dir(path, wanted):
    """`<path>/<ワークフロー名>.json` を読み、{名前: 一覧} を返す。

    **無いファイルを空の配列にしない。** 取得できなかったものは鍵を置かず、
    `check_one` が「確かめられていません」（2）にする。空配列を置くと
    「一度も走っていません」（1）と誤報する —— 原因も手当ても違う。
    """
    out = {}
    for name in wanted:
        f = os.path.join(path, f"{name}.json")
        if not os.path.exists(f):
            continue
        try:
            with open(f, encoding="utf-8") as fh:
                out[name] = json.load(fh)
        except (OSError, json.JSONDecodeError) as e:
            print(f"::warning::{name} の一覧を読めません（{e}）。"
                  f"確かめられていません")
    return out


def main(argv):
    root = os.environ.get("GATE_WATCH_ROOT", ".")
    args = argv[1:]

    # 対象の一覧だけを出す（ワークフローの取得ループが読む）。
    if args and args[0] == "--list":
        for name in sorted(scheduled_workflows(root)):
            print(name)
        return 0

    if args and args[0] == "--runs-dir":
        if len(args) < 2:
            print("--runs-dir にディレクトリを渡してください", file=sys.stderr)
            return 2
        payload = load_runs_dir(args[1], scheduled_workflows(root))
    else:
        raw = sys.stdin.read() if not args else open(args[0], encoding="utf-8").read()
        try:
            payload = json.loads(raw) if raw.strip() else None
        except json.JSONDecodeError as e:
            print(f"run の一覧が JSON として読めません: {e}。確かめられていません",
                  file=sys.stderr)
            return 2

    code, lines = check(payload, root, datetime.now(timezone.utc))
    for ln in lines:
        print(ln)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
