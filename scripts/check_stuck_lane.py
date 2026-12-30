#!/usr/bin/env python3
"""待ち行列に長く残っている run が無いかを見る。

**止まったレーンは、赤ではなく「何も起きない」として現れる。**

実測 2026-10-28: eBPF ビルドのために重いランナー（`edr-selfhosted`）を
手順どおり止めたセッションが、撤収（README の最後の 2 行）を実行しないまま
消えた。`edr-selfhosted` を要求する検査は**どれも実行できる先が無い**まま
9 時間が過ぎ、待ち行列は 153 件に積み上がった。誰も気づかなかったのは、
失敗していないからである —— run は queued のまま、赤も緑も出さない。

**待っているだけの run は、いつまでも判定を出さない。** 実測 2026-10-29:
最古の待機は 37.6 時間だった（GitHub の文書には 24 時間を超えた run を
破棄するとあるが、この repo では 37 時間待っている run が残っていた。
**破棄されるかどうかに関わらず、判定は出ていない**）。これは
「実行されていない緑/赤」と同じ状態である。

印（マーカー）の運用も足したが、人の規律に頼るものは忘れられる —— 今日
2 件目だった（1 件目は sparse-checkout の残骸）。**忘れても気づけるように、
毎時の Heartbeat から行列の齢を測る。**

入力は `gh api` が返す run の一覧（JSON）。ネットワークを触らないので、
試験からそのまま呼べる。
"""
import json
import os
import sys
from datetime import datetime, timezone

# **手元（Windows の cp932）でも読める形で出す。** 既定のままだと日本語の
# 書き出しで UnicodeEncodeError になり、検査の中身ではなく環境のせいで落ちる。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

# 重いレーンの job は中央値 17 分かかる（Targeted checks、2026-10-27 実測）。
# その後ろに数本並べば 1 時間は正常に起こりうるので、既定は 90 分に置く。
# **閾値はノイズの上・異常の下で挟む** —— 今回の事故は 9 時間だった。
DEFAULT_LIMIT_MIN = 90


def oldest_wait_minutes(runs, now):
    """最も長く待っている run の待ち時間（分）と、その run を返す。"""
    worst = None
    worst_min = 0.0
    for r in runs:
        created = r.get("createdAt") or r.get("created_at")
        if not created:
            continue
        t = datetime.fromisoformat(created.replace("Z", "+00:00"))
        mins = (now - t).total_seconds() / 60
        if mins > worst_min:
            worst_min, worst = mins, r
    return worst_min, worst


def diagnose(in_progress):
    """行列の齢だけでは「止まった」と「追いついていない」が区別できない。

    **健全に混んでいるレーンには、必ず 1 本 `in_progress` が居る。止まった
    レーンには 0 本。** 実行中の本数が、この 2 つを分ける唯一の目印である。

    実測 2026-10-28: 止まった 9 時間は実行中 0 本・滞留 103 本だった。
    立て直した直後は実行中 3 本・滞留 88 本で、**最古の滞留は 24 時間を
    超えたまま**だった（main は concurrency group を SHA ごとに分けて
    `cancel-in-progress: false` にしているので、1 台で直列に消化する設計。
    深い行列は正常状態でも起きる）。

    どちらも「判定が出ない」ので赤にする —— **手当てが違うだけ**である。
    止まっているなら立て直す。追いついていないなら移すか台数を増やす。
    実行中の本数が分からないときは断定しない（None）。
    """
    if in_progress is None:
        return ("レーンが詰まっています",
                "セルフホストランナーが止まっているか、追いついていません")
    if in_progress == 0:
        return ("レーンが止まっています",
                "待っている run があるのに実行中が 0 本です。"
                "ランナーが止まっています（立て直し方は下記）")
    return (f"レーンが追いついていません（実行中 {in_progress} 本）",
            f"ランナーは動いていますが（実行中 {in_progress} 本）、"
            "行列が捌けていません。ジョブを移すか台数を見直してください")


def check(payload, limit_min, now, in_progress=None, ignore=frozenset()):
    """(終了コード, 表示する行) を返す。

    終了コード 2 は「確かめられなかった」。**0 件と読み違えないこと** ——
    取得が失敗したときに緑を返すと、この検査そのものが居なくなる。

    `in_progress` は実行中の run の本数。渡すと、赤の文面が「止まっている」と
    「追いついていない」を名指しする（`diagnose`）。渡さなくても判定は変わらない。
    """
    if not isinstance(payload, list):
        return 2, ["待ち行列の一覧を読めませんでした（期待した形ではありません）。"
                   "確かめられていません"]
    notes = []
    if ignore:
        payload, notes = drop_ignored(payload, ignore)
    if not payload:
        return 0, notes + ["待ち行列は空です"]

    worst_min, worst = oldest_wait_minutes(payload, now)
    if worst is None:
        return 2, ["一覧に createdAt を持つ run がありません。確かめられていません"]

    head = f"待機中 {len(payload)} 件 / 最長 {worst_min:.0f} 分（上限 {limit_min} 分）"
    if in_progress is not None:
        head += f" / 実行中 {in_progress} 本"
    if worst_min <= limit_min:
        return 0, notes + [head]

    title, why = diagnose(in_progress)
    run_id = worst.get("databaseId")
    ident = f"run {run_id}, " if run_id else ""
    lines = notes + [
        head,
        f"::error title={title}::"
        f"{worst_min:.0f} 分待っている run があります"
        f"（{ident}{worst.get('name', '?')} / {worst.get('headBranch', '?')}）。"
        f"{why}。"
        f"deploy/ci-runner/README.md の「レーンが止まっていないか」を見てください",
        "",
        "**止まったレーンは赤ではなく無反応として現れます。** queued の run は",
        "判定を出さないまま残ります（GitHub の文書は 24 時間で破棄すると言うが、",
        "この repo では 5 日を超えて残った。下記）。",
    ]
    if run_id and in_progress:
        # ★**ランナーが動いているのに 1 本だけ残るのは、レーンではなくその run の
        #   問題のことがある。** 実測 2026-12-07〜13: Sync Guard の run 47900646759
        #   （pull_request_target、PR #2315 は 12-08 にマージ済み）が **jobs が空のまま**
        #   queued で 5.8 日残り、この検査が毎時 83 回以上赤を出し続けた。ジョブが
        #   作られていないので、どのランナーも拾えない。上の文面は「追いついていない」
        #   と案内するだけで、手当て（その run を取り消す）を言っていなかった。
        lines += [
            "",
            f"1 本だけ残っているなら、まず `gh run view {run_id} --json jobs` を見る。",
            "jobs が空なら、ジョブが作られなかった孤児で、ランナーを直しても捌けない。",
            f"元の PR が閉じていれば `gh run cancel {run_id}` で取り消す。",
        ]
    return 1, lines


def drop_ignored(payload, ignore):
    """消せない孤児の run を判定から外す。**黙っては外さない。**

    実測 2026-12-07〜14: Sync Guard の run 47900646759 は jobs が空のまま
    queued で残り、`gh run cancel`・`force-cancel`（409「まだ queued されて
    いない」）・`gh run delete`（403）の**どれも効かなかった**。利用者の手で
    取り除けない run が 1 本あるだけで、この検査は毎時赤を出し続け、**本物の
    詰まりが来ても同じ赤に埋もれる**。

    ★**「jobs が空なら外す」と自動で判定しない。** concurrency の順番を
    待っている run も jobs が空のまま queued に見えるので、止まったレーンを
    見落とす。外すのは、人が確かめて番号で名指しした run だけ。

    外した run が待ち行列に居れば ::warning を、居なくなっていれば ::notice
    （名指しを外してよい）を出す。
    """
    kept, notes, seen = [], [], set()
    for r in payload:
        rid = r.get("databaseId")
        if rid in ignore:
            seen.add(rid)
            notes.append(
                f"::warning title=判定から外した run::run {rid}"
                f"（{r.get('name', '?')} / {r.get('headBranch', '?')}）は"
                "取り除けない孤児として STUCK_LANE_IGNORE_RUNS で外しています")
            continue
        kept.append(r)
    for rid in sorted(ignore - seen):
        notes.append(
            f"::notice title=名指しが古くなっています::run {rid} はもう待ち行列に"
            "居ません。STUCK_LANE_IGNORE_RUNS から外してください")
    return kept, notes


def ignored_runs(env):
    """`STUCK_LANE_IGNORE_RUNS`（カンマか空白区切りの run 番号）を読む。"""
    raw = env.get("STUCK_LANE_IGNORE_RUNS") or ""
    out = set()
    for tok in raw.replace(",", " ").split():
        try:
            out.add(int(tok))
        except ValueError:
            print(f"::warning::STUCK_LANE_IGNORE_RUNS の {tok!r} は番号として読めないので無視します",
                  file=sys.stderr)
    return frozenset(out)


def in_progress_count(env):
    """実行中の本数（`STUCK_LANE_IN_PROGRESS`）。

    **読めない値を 0 にしない。** 0 は「止まっている」という断定なので、
    空や非数は None（分からない）にする。
    """
    raw = (env.get("STUCK_LANE_IN_PROGRESS") or "").strip()
    try:
        return int(raw)
    except ValueError:
        return None


def main(argv):
    limit_min = int(os.environ.get("STUCK_LANE_LIMIT_MIN", DEFAULT_LIMIT_MIN))
    raw = sys.stdin.read() if len(argv) < 2 else open(argv[1], encoding="utf-8").read()
    try:
        payload = json.loads(raw) if raw.strip() else None
    except json.JSONDecodeError as e:
        print(f"待ち行列の一覧が JSON として読めません: {e}。確かめられていません",
              file=sys.stderr)
        return 2
    code, lines = check(payload, limit_min, datetime.now(timezone.utc),
                        in_progress_count(os.environ), ignored_runs(os.environ))
    for ln in lines:
        print(ln)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
