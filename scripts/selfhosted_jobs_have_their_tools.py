#!/usr/bin/env python3
"""自前ランナーに載りうるジョブが使う道具が、ランナー image に入っていることを留める。

    python3 scripts/selfhosted_jobs_have_their_tools.py

## なぜ要るか

**ジョブを自前ランナーへ移すと、GitHub ホストが最初から持っていた道具が消える。**
`runs-on` が `${{ vars.CI_RUNNER_LIGHT || vars.CI_RUNNER || 'ubuntu-latest' }}`
の形なので、**変数を 1 つ設定するだけで行き先が変わる** —— ワークフローも
Dockerfile も 1 行も変えずに、ジョブは道具の無い機械へ移る。

実測 (2026-11-24〜29): `heartbeat.yml` の `notify-path` が 5 日間毎時赤だった。

    deploy/scripts/ssm-run.sh: line 172: aws: command not found

最後の緑は 11-24 05:15Z で**ランナーは GitHub ホスト**。11-24 09:16Z に
`CI_RUNNER_LIGHT` が作られた瞬間に自前ランナーへ移り、`aws` が無いので
**検査そのものが走らなくなった**（後段は skipped）。赤は出ていたが、
「通知経路が壊れているか」は 5 日間誰も測っていない。

## ★ ジョブの `run:` に道具の名前が出てこないことがある

`notify-path` は `aws` と書いていない。書いてあるのは

    exec bash deploy/scripts/ssm-run.sh "${DEPLOY_INSTANCE_ID}" ... 240

で、`aws` を呼ぶのは**その中**である。だから**ワークフローの字面だけを見る
検査では、この障害は捕まらない。** 下の INDIRECT が、道具を要求する
スクリプトを名前で引き受ける。

## 測り方

1. `.github/workflows/*.yml` の各ジョブの `runs-on` に `vars.CI_RUNNER` が
   現れるものだけを対象にする（`ubuntu-latest` 固定のジョブは対象外）
2. そのジョブの `run:` から、**コメント行を落として**道具を拾う
3. 拾った道具が `deploy/ci-runner/Dockerfile` に入っているかを見る

★ 道具の一覧は**わざと狭い**。`setup-go` / `setup-node` のように action が
運んでくるものは入れない（image に無くて正しい）。偽の赤を出す検査は、
次の人が読まなくなる。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

# 手元（cp932）で流すと、検査が通っていても最後の表示で UnicodeEncodeError になり
# 非ゼロで終わる（`check_stuck_lane.py` と同じ形）。★共通モジュールにまとめない
# —— CI は `python3 -I` で流すので兄弟モジュールの import が通らない。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
DOCKERFILE = ROOT / "deploy" / "ci-runner" / "Dockerfile"

# image に在るべき道具 -> Dockerfile 側でそれを入れている証拠（どれか 1 つ在れば可）
TOOLS: dict[str, tuple[str, ...]] = {
    "aws": ("awscli.zip", "aws --version"),
    "gh": ("/usr/local/bin/gh",),
    "jq": ("jq",),
    "curl": ("curl",),
    "git": ("git",),
    "unzip": ("unzip",),
    "psql": ("postgresql-client",),
    "createdb": ("postgresql-client",),
    "dropdb": ("postgresql-client",),
    "python3": ("python3",),
    "clang": ("clang",),
    "bpftool": ("bpftool",),
}

# ★ 道具の名前が `run:` に出てこない経路。中で呼ぶものを名前で引き受ける。
INDIRECT: dict[str, tuple[str, ...]] = {
    "ssm-run.sh": ("aws",),
    "verify-ec2.sh": ("aws",),
    "ec2-change-log.sh": ("aws",),
}


def strip_comments(text: str) -> str:
    """`#` から行末までを落とす。**注記で検査を満たせないようにする。**"""
    out = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        out.append(line.split(" #", 1)[0])
    return "\n".join(out)


def tools_used(run_text: str) -> set[str]:
    body = strip_comments(run_text)
    used: set[str] = set()
    for script, needs in INDIRECT.items():
        if script in body:
            used.update(needs)
    for tool in TOOLS:
        # 行頭・`|`・`;`・`&&`・`$(`・`exec ` などの直後に来る語だけを数える。
        if re.search(rf"(?:^|[\n;|&(]|\$\(|\bexec\s+|\bsudo\s+)\s*{re.escape(tool)}\b", body):
            used.add(tool)
    return used


def job_run_text(job: dict) -> str:
    chunks = []
    for step in job.get("steps") or []:
        if isinstance(step, dict) and isinstance(step.get("run"), str):
            chunks.append(step["run"])
    return "\n".join(chunks)


def on_selfhosted(job: dict) -> bool:
    runs_on = job.get("runs-on")
    return isinstance(runs_on, str) and "vars.CI_RUNNER" in runs_on


def main() -> int:
    if not DOCKERFILE.is_file():
        print(f"NG: {DOCKERFILE} がありません", file=sys.stderr)
        return 2
    dockerfile = strip_comments(DOCKERFILE.read_text(encoding="utf-8"))

    files = sorted(WORKFLOWS.glob("*.yml"))
    if not files:
        print(f"NG: {WORKFLOWS} にワークフローがありません（0 本を走査して緑を返さない）", file=sys.stderr)
        return 2

    problems: list[str] = []
    checked = 0
    for path in files:
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            print(f"NG: {path.name} を読めません: {exc}", file=sys.stderr)
            return 2
        if not isinstance(doc, dict):
            continue
        for name, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict) or not on_selfhosted(job):
                continue
            checked += 1
            for tool in sorted(tools_used(job_run_text(job))):
                evidence = TOOLS[tool]
                if not any(e in dockerfile for e in evidence):
                    problems.append(
                        f"{path.name} / {name}: `{tool}` を使いますが、"
                        f"deploy/ci-runner/Dockerfile が入れていません。\n"
                        f"  自前ランナーに載ると `{tool}: command not found` で"
                        f"**検査そのものが走りません**（赤は出ますが、"
                        f"測りたかったことは測れていません）。"
                    )

    if checked == 0:
        print(
            "NG: 自前ランナーに載りうるジョブが 1 本も見つかりませんでした。"
            "走査が届いていません（0 本を走査して緑を返さない）",
            file=sys.stderr,
        )
        return 2

    if problems:
        for p in problems:
            print(f"NG: {p}")
        return 1

    print(f"自前ランナーに載りうる {checked} ジョブの道具は image に在ります")
    return 0


if __name__ == "__main__":
    sys.exit(main())
