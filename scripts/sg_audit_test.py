#!/usr/bin/env python3
"""sg_audit.classify の検査。**AWS を呼ばない**ので CI でそのまま回る。

判定そのものを動かす。実 AWS に当てる部分（fetch）は CI では回らないので、
ここで守るのは「何を違反と数えるか」だけ。
"""

import sys

import sg_audit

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


def sg(name, perms, gid=None):
    return {"GroupId": gid or ("sg-" + name), "GroupName": name,
            "IpPermissions": perms}


def perm(proto="tcp", frm=None, to=None, cidrs=("0.0.0.0/0",), v6=()):
    return {"IpProtocol": proto, "FromPort": frm, "ToPort": to,
            "IpRanges": [{"CidrIp": c} for c in cidrs],
            "Ipv6Ranges": [{"CidrIpv6": c} for c in v6]}


FAILS = []


def check(name, got, want):
    if got != want:
        FAILS.append("%s: got %r, want %r" % (name, got, want))


# ─── 何を違反と数えるか ───────────────────────────────────────────────

# 80/443 は意図した公開なので数えない。
_, unknown, _ = sg_audit.classify(
    [sg("web", [perm(frm=80, to=80), perm(frm=443, to=443)])], {})
check("80/443 は数えない", len(unknown), 0)

# ★21 (FTP) を数えること。初版は管理ポートを手で列挙していて**21 が漏れていた**。
_, unknown, _ = sg_audit.classify([sg("x", [perm(frm=21, to=21)])], {})
check("FTP を数える", len(unknown), 1)

# 名前を知らないポートも数えること（列挙に頼っていない証拠）。
findings, unknown, _ = sg_audit.classify([sg("x", [perm(frm=54321, to=54321)])], {})
check("名前の無いポートも数える", len(unknown), 1)
check("名前が無ければポート番号で出す", findings[0]["what"], "port 54321-54321")

# 範囲指定の中に管理ポートが入っていたら、その名前を出すこと。
findings, _, _ = sg_audit.classify([sg("x", [perm(frm=20, to=25)])], {})
check("範囲の中の名前を拾う", "SSH" in findings[0]["what"], True)
check("範囲の中の FTP も拾う", "FTP" in findings[0]["what"], True)

# 全プロトコル開放は最優先で出すこと。
findings, _, _ = sg_audit.classify([sg("x", [perm(proto="-1")])], {})
check("全プロトコル開放", findings[0]["what"], "ALL PROTOCOLS/PORTS")

# 特定 IP だけの許可は違反ではない。
_, unknown, _ = sg_audit.classify(
    [sg("x", [perm(frm=22, to=22, cidrs=("10.0.0.0/16",))])], {})
check("特定 CIDR は数えない", len(unknown), 0)

# ★IPv6 の全開も数えること。v4 だけ見ていると片側だけ閉じて緑になる。
_, unknown, _ = sg_audit.classify(
    [sg("x", [perm(frm=22, to=22, cidrs=(), v6=("::/0",))])], {})
check("IPv6 の ::/0 も数える", len(unknown), 1)

# ★全世界でなくても、公開レンジに開いていれば数えること。
# 2026-09-29 実例: 8091/tcp 1.0.0.0/16（意図は VPC の 10.0.0.0/16 と見られる）。
# 0.0.0.0/0 の完全一致だけを見ていた初版はこれを素通りした。
findings, unknown, _ = sg_audit.classify(
    [sg("x", [perm(frm=8091, to=8091, cidrs=("1.0.0.0/16",))])], {})
check("公開レンジ /16 を数える", len(unknown), 1)
check("どこに開いているかを出す", findings[0]["cidrs"], ["1.0.0.0/16"])

# 単一ホストの名指し (/32・/128) は意図が明らかなので数えない。
_, unknown, _ = sg_audit.classify(
    [sg("x", [perm(frm=22, to=22, cidrs=("198.51.100.93/32",),
                   v6=("2001:db8::1/128",))])], {})
check("単一ホストは数えない", len(unknown), 0)

# 私有アドレスの範囲は数えない（RFC1918 と IPv6 ULA）。
_, unknown, _ = sg_audit.classify(
    [sg("x", [perm(frm=22, to=22, cidrs=("172.16.0.0/12", "192.168.1.0/24"),
                   v6=("fd00::/8",))])], {})
check("私有アドレスの範囲は数えない", len(unknown), 0)

# 小さな公開レンジ (/31) でも数える。/32 だけが例外。
# （203.0.113.0/24 などの文書用レンジは ipaddress が is_private 扱いするので
#   例に使わないこと。実在の公開アドレスで試す）
_, unknown, _ = sg_audit.classify(
    [sg("x", [perm(frm=22, to=22, cidrs=("8.8.8.0/31",))])], {})
check("公開 /31 も数える", len(unknown), 1)

# 私有と公開が混ざっていたら、公開の方だけを出す。
findings, _, _ = sg_audit.classify(
    [sg("x", [perm(frm=22, to=22, cidrs=("10.0.0.0/16", "1.0.0.0/16"))])], {})
check("混在は公開側だけを出す", findings[0]["cidrs"], ["1.0.0.0/16"])

# 読めない CIDR は数える側に倒す。
_, unknown, _ = sg_audit.classify(
    [sg("x", [perm(frm=22, to=22, cidrs=("not-a-cidr",))])], {})
check("読めない CIDR は数える", len(unknown), 1)

# ─── 台帳（ラチェット） ───────────────────────────────────────────────

known = sorted(sg_audit.KNOWN_OPEN)
check("台帳が空でない", len(known) > 0, True)

# 台帳に載っている口は違反にならない。鍵は「名前/proto/範囲」。
name, proto_ports = known[0].split("/", 1)
proto, ports = proto_ports.split("/", 1)
frm, to = (int(x) for x in ports.split("-"))
_, unknown, stale = sg_audit.classify(
    [sg(name, [perm(proto=proto, frm=frm, to=to)])], {})
check("台帳の口は違反にしない", len(unknown), 0)
# 他の台帳項目は「もう開いていない」として出る。
check("閉じた台帳項目は陳腐化として出る", len(stale), len(known) - 1)

# ★SG を作り直して ID が変わっても、同じ口を「新しい違反」にしないこと。
_, unknown, _ = sg_audit.classify(
    [sg(name, [perm(proto=proto, frm=frm, to=to)], gid="sg-brandnew")], {})
check("ID が変わっても同じ口", len(unknown), 0)

# ─── 付いている先 ─────────────────────────────────────────────────────

findings, _, _ = sg_audit.classify(
    [sg("x", [perm(frm=22, to=22)], gid="sg-1")],
    {"sg-1": ["host-a(running)", "eni:eni-1"]})
check("付いている先を運ぶ", findings[0]["attached"], ["host-a(running)", "eni:eni-1"])

findings, _, _ = sg_audit.classify([sg("x", [perm(frm=22, to=22)], gid="sg-2")], {})
check("未アタッチは空", findings[0]["attached"], [])

if FAILS:
    print("FAIL (%d)" % len(FAILS))
    for f in FAILS:
        print("  " + f)
    sys.exit(1)
print("ok - sg_audit.classify")
