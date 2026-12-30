#!/usr/bin/env python3
"""セキュリティグループの「インターネットに開いている口」を数えるラチェット。

2026-09-28 の棚卸しで、この account の SG 39 件のうち 16 件が管理ポートを
`0.0.0.0/0` に開いていた。うち 1 件は**稼働中のホストの SSH** で、
直近 7 日に 1186 件のブルートフォースを実際に受けていた（鍵認証だけで
持ちこたえていた）。未使用の 11 件を削除し、残りを絞って 6 件にした。

**この検査は「次に何かを立てたときに開く」を拾うためにある。** 未アタッチの
SG は今は無害だが、インスタンスに付いた瞬間に開く。棚卸しは一度やっても
すぐ古びるので、ラチェットにして CI に置く。

## 数え方（★列挙ではなく除外）

初版は「管理ポートの一覧」を手で並べていて、**21 (FTP) を入れ忘れていた**。
その結果 `default` SG を「SSH 全開 1 件」と報告したが、実際は
21 / 22 / 60000-60010 の 3 件だった。

だから逆にする ——「**意図して公開するポート（`PUBLIC_OK`）を除外して、
残り全部**」を数える。除外リストは短い方が安全で、列挙リストは必ず古びる。

## 落ちたときにやること

`docs/ops/セキュリティグループの棚卸し.md`。**許可を足して黙らせる前に、
その口が本当に要るのかを見ること。**
"""

from __future__ import annotations

import ipaddress
import json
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

# 意図してインターネットに公開するポート。**ここだけが除外**。
PUBLIC_OK = {80, 443}

# 読みやすさのための名前。判定には使わない（使うと「名前が無い口」が漏れる）。
PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "telnet", 25: "SMTP", 445: "SMB",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "Postgres",
    5985: "WinRM", 5986: "WinRM-s", 6379: "Redis", 8080: "http-alt",
    9091: "gRPC-ingest", 9200: "Elasticsearch", 11211: "memcached",
    27017: "MongoDB",
}

# ─── 台帳 ─────────────────────────────────────────────────────────────
#
# **いま開いている口。全部が「使用中の SG」で、全部が既知。**
# 2026-09-28 実測。新しい口が増えたら落ちる。
#
# ★**減ったときも落ちる。** 閉じたのに台帳に残っていると、次に同じ口が
# 開いたときに気づけない（[[feedback_ledgers_must_follow_the_change.md]] の型）。
KNOWN_OPEN = {
    # edr-server-SG の 8080 は 2026-09-28 に閉じた（VPC 内 10.0.0.0/16 のみ）。
    # 端末は 443（Caddy）へ移した。再び開いたら落ちること。
    "Vulnerability-Mgmt-SG/tcp/22-22":
        "別プロジェクト Vulnerability-Mgmt（停止中）。起動した瞬間に開く",
    "Vulnerability-Mgmt-SG/tcp/3002-3002":
        "別プロジェクト Vulnerability-Mgmt（停止中）",
    "Vulnerability-Mgmt-SG/tcp/8082-8082":
        "別プロジェクト Vulnerability-Mgmt（停止中）",
    "Vulnerability-Mgmt-SG/tcp/8091-8091":
        "別プロジェクト Vulnerability-Mgmt（停止中）",
    "launch-wizard-8/tcp/22-22":
        "別プロジェクト GPT-test-h（停止中）。起動した瞬間に開く",
}


def key_of(group_name: str, proto: str, frm, to) -> str:
    """台帳の鍵。**SG の ID は使わない** —— 作り直すと ID が変わるので、
    同じ口が「新しい違反」に見える。名前とポートで数える。"""
    return "%s/%s/%s-%s" % (group_name, proto, frm, to)


def is_exposed_cidr(cidr: str) -> bool:
    """この送信元は「インターネットの誰か」に開いているか。

    ★**`0.0.0.0/0` との一致だけを見てはいけない。** 2026-09-29 に
    `8091/tcp 1.0.0.0/16`「From PentestPlatform」が見つかった。相手は同じ
    VPC の 10.0.7.38 で、意図は `10.0.0.0/16` だったと見られる（0 が 1 つ
    抜けた）。実際には APNIC 管理の公開レンジ 65,536 アドレスに開いていて、
    意図した相手は通していなかった。全世界ではないので、完全一致の検査は
    素通りしていた。

    だからここも除外で数える ——「**私有アドレスの範囲**」と「**単一の
    ホスト（/32・/128）**」だけを除いて、残りの送信元は全部数える。
    単一ホストは運用 PC などを名指しで許可したもので、意図が明らか。
    読めない CIDR は数える側に倒す。
    """
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return True
    if net.prefixlen == net.max_prefixlen:
        return False
    return not net.is_private


def exposed_cidrs(perm: dict) -> list:
    v4 = [r.get("CidrIp", "") for r in perm.get("IpRanges", [])]
    v6 = [r.get("CidrIpv6", "") for r in perm.get("Ipv6Ranges", [])]
    return [c for c in v4 + v6 if is_exposed_cidr(c)]


def describe(perm: dict) -> str:
    proto = perm.get("IpProtocol")
    frm, to = perm.get("FromPort"), perm.get("ToPort")
    if proto == "-1":
        return "ALL PROTOCOLS/PORTS"
    hits = [n for p, n in PORT_NAMES.items()
            if frm is not None and to is not None and frm <= p <= to]
    return ",".join(hits) if hits else "port %s-%s" % (frm, to)


def classify(groups: list, attached: dict) -> tuple:
    """(findings, unknown, stale) を返す。

    findings は開いている口、unknown は台帳に無いもの、stale は台帳にあるのに
    もう開いていないもの。**AWS を呼ばない**ので検査から直接呼べる。
    """
    findings = []
    for g in groups:
        name = g.get("GroupName", "")
        for perm in g.get("IpPermissions", []):
            cidrs = exposed_cidrs(perm)
            if not cidrs:
                continue
            proto = perm.get("IpProtocol")
            frm, to = perm.get("FromPort"), perm.get("ToPort")
            if proto != "-1" and frm == to and frm in PUBLIC_OK:
                continue
            findings.append({
                "key": key_of(name, proto, frm, to),
                "sg": g.get("GroupId", ""),
                "name": name,
                "what": describe(perm),
                "cidrs": cidrs,
                "attached": attached.get(g.get("GroupId", ""), []),
            })

    seen = {f["key"] for f in findings}
    unknown = [f for f in findings if f["key"] not in KNOWN_OPEN]
    stale = sorted(k for k in KNOWN_OPEN if k not in seen)
    return findings, unknown, stale


# ─── AWS から読む ─────────────────────────────────────────────────────


def aws_json(args: list) -> dict:
    """aws CLI を呼ぶ。**失敗は黙って飛ばさない。**

    権限が無いときに空の結果で続けると「違反 0 件」になり、**検査が緑を返す**。
    それがこの repo で何度も起きている偽の緑なので、ここで終了コード 2 で死ぬ。
    """
    r = subprocess.run(["aws"] + args, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(
            "aws %s が失敗しました。**権限不足かもしれません。**\n"
            "この検査は AWS を読めないときに緑を返しません（偽の緑になるため）。\n"
            "必要な権限は docs/ops/セキュリティグループの棚卸し.md。\n\n%s\n"
            % (" ".join(args), r.stderr.strip()[:600]))
        sys.exit(2)
    return json.loads(r.stdout) if r.stdout.strip() else {}


def fetch() -> tuple:
    groups = aws_json(["ec2", "describe-security-groups", "--output", "json"])["SecurityGroups"]

    attached: dict = {}
    for res in aws_json(["ec2", "describe-instances", "--output", "json"])["Reservations"]:
        for inst in res["Instances"]:
            tag = next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), "")
            for g in inst.get("SecurityGroups", []):
                attached.setdefault(g["GroupId"], []).append(
                    "%s(%s)" % (tag or inst["InstanceId"], inst["State"]["Name"]))

    # ★**instance だけ見てはいけない。** SG は ENI（Lambda / RDS / ELB / NAT /
    # VPC endpoint / EFS / ECS）にも付く。ここを見ていなかったせいで、棚卸しの
    # ときに「未アタッチ」と判定した 12 件のうち 1 件（default）が実は使用中だった。
    for eni in aws_json(["ec2", "describe-network-interfaces", "--output", "json"])["NetworkInterfaces"]:
        if not eni.get("Attachment"):
            continue
        for g in eni.get("Groups", []):
            attached.setdefault(g["GroupId"], []).append("eni:" + eni["NetworkInterfaceId"])

    return groups, attached


def main() -> int:
    groups, attached = fetch()
    findings, unknown, stale = classify(groups, attached)

    print("SG %d 件 / インターネットに開いている口 %d 件 "
          "（既知 %d・未知 %d・陳腐化した台帳 %d）"
          % (len(groups), len(findings), len(findings) - len(unknown),
             len(unknown), len(stale)))
    print()
    for f in sorted(findings, key=lambda x: x["key"]):
        mark = "NEW " if f["key"] in {u["key"] for u in unknown} else "    "
        who = ", ".join(f["attached"]) or "(未アタッチ)"
        print("%s%-46s %-22s %s" % (mark, f["key"], f["what"], who))

    problems = []
    for u in unknown:
        who = ", ".join(u["attached"]) or "(未アタッチ)"
        problems.append(
            "%s (%s) が %s に開いています: %s — %s"
            % (u["key"], u["sg"], ", ".join(u["cidrs"]), u["what"], who))
    for k in stale:
        problems.append(
            "%s はもう開いていません（%s）。KNOWN_OPEN から消してください"
            % (k, KNOWN_OPEN[k]))

    if problems:
        print()
        print("** %d 件の指摘 **" % len(problems))
        for p in problems:
            print("  - " + p)
        print()
        print("許可を足して黙らせる前に、その口が本当に要るのかを見ること。")
        print("手順: docs/ops/セキュリティグループの棚卸し.md")
        return 1

    print()
    print("開いている口はすべて台帳どおりです。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
