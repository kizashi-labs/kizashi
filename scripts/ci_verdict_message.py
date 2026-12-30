#!/usr/bin/env python3
"""`ci-verdict` が出す文面を、**実測**で選ぶ。

    python3 scripts/ci_verdict_message.py --changes-result <result> [--jobs <file>]

## なぜ要るか

`ci-verdict`（「検査が実際に走ったか」）は `changes` が成功していないときに
落ちて、下流 11 本のスキップが経路フィルタではないことを外に出します。
その文面は長らく **「再実行してください」** で終わっていました。

2026-10-06 に実測した場面（ランナーが混んで `changes` が 5 分の上限に
当たり `cancelled` になった）では、それが正しい助言でした。

**しかし 2026-10-27 の場面では逆でした。** GitHub ホストのプールが割り当てを
返さなくなり、`changes` を含む 15 本が**ランナーに割り当たる前に 2 秒で
failure** になりました。このとき `docs/ops/CI停止中の回し方.md` は
**まとめて流し直すことを実測つきで禁じています**（1 回目の復旧枠を数時間で
使い切った記録）。

つまり **この故障のときに唯一喋れるジョブが、運用文書と逆のことを勧めて
いた**。同じ `changes = failure` でも、助言は正反対になります。

## どう見分けるか —— 当て推量をしない

`needs` には `result` しか来ないので、**この run のジョブを Actions API で
読みます**。割り当たらなかったジョブは `runner_id` が 0（または欠落）で、
`steps` を持ちません。実測:

    変更前の ci-verdict (job 121943242516)  runner_id 0 / steps 無し / 2 秒
    変更後の ci-verdict (job 121967988282)  runner_id 23 / steps 4 つ / 24 秒

**読めなかったときは「割り当ては正常だった」と言いません。** `unknown` と
言って、両方の可能性を出します（`migration_collision_radar.py` が「gh が
読めないときに衝突 0 件と言わない」のと同じ理由）。黙って片方に倒すと、
この道具が無くそうとしている当て推量そのものになります。
"""

import argparse
import json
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

DOC = "docs/ops/CI停止中の回し方.md"

# 割り当てが返らなかったジョブの見分け方。`conclusion` が failure のものだけを
# 見るので、queued / in_progress / skipped は最初から入りません（それらに
# ランナーが無いのは当たり前で、故障の証拠になりません）。
UNASSIGNED = "unassigned"
ASSIGNED = "assigned"
UNKNOWN = "unknown"


def never_started(job: dict) -> bool:
    """ランナーに割り当たらないまま failure になったか。

    `runner_id` が 0 か欠落で、かつ `steps` が 1 つも無いこと。片方だけでは
    判定しません —— 実行はしたが 1 ステップも記録されないことも、割り当たって
    いるのに runner_id を返さないこともありえます。
    """
    if job.get("conclusion") != "failure":
        return False
    return not job.get("runner_id") and not job.get("steps")


def classify(jobs_text: str | None) -> tuple[str, list[str]]:
    """(判定, 割り当たらなかったジョブ名) を返す。読めなければ UNKNOWN。"""
    if not jobs_text:
        return UNKNOWN, []
    try:
        data = json.loads(jobs_text)
    except (ValueError, TypeError):
        return UNKNOWN, []
    jobs = data.get("jobs") if isinstance(data, dict) else None
    if not isinstance(jobs, list) or not jobs:
        # 空の一覧を「割り当ては正常だった」と読まない。
        return UNKNOWN, []
    stuck = [str(j.get("name", "?")) for j in jobs if isinstance(j, dict) and never_started(j)]
    return (UNASSIGNED if stuck else ASSIGNED), stuck


def message(changes_result: str, verdict: str, stuck: list[str]) -> str:
    head = (
        "changes が %s です。下流 11 本のスキップは経路フィルタではありません。"
        "この run は何も検査していません" % changes_result
    )
    if verdict == UNASSIGNED:
        names = "、".join(stuck[:5]) + ("ほか" if len(stuck) > 5 else "")
        return (
            head
            + "。**ランナーに割り当たらないまま落ちたジョブが %d 本あります**"
            "（%s）。これは検査の失敗ではなく、測っていない状態です。"
            "**再実行しないこと** —— %s が、まとめて流し直すと復旧枠を"
            "使い切ると記録しています。戻ったかは ubuntu-latest のジョブの "
            "runner_id が 0 以外になり steps が入るかで見ます"
            % (len(stuck), names, DOC)
        )
    if verdict == ASSIGNED:
        return head + "ので、再実行してください"
    return (
        head
        + "。**この run のジョブ一覧を読めなかったので、原因は判定できません**"
        "（unknown。割り当ては正常だったとは言えません）。"
        "**再実行の前に**、落ちたジョブの runner_id と steps を見てください。"
        "runner_id が 0 で steps が無ければ割り当て不能で、再実行しても同じです"
        "（%s）" % DOC
    )


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--changes-result", required=True)
    ap.add_argument("--jobs", default="", help="Actions API のジョブ一覧 JSON。無ければ unknown")
    args = ap.parse_args(argv)

    if args.changes_result == "success":
        print("changes = success")
        return 0

    text = None
    if args.jobs:
        p = pathlib.Path(args.jobs)
        if p.is_file():
            try:
                text = p.read_text(encoding="utf-8")
            except OSError:
                text = None

    verdict, stuck = classify(text)
    print("changes = %s / 割り当ての判定 = %s" % (args.changes_result, verdict))
    for name in stuck:
        print("  割り当たらないまま failure: %s" % name)
    print("::error::" + message(args.changes_result, verdict, stuck))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
