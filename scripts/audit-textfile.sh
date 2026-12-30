#!/usr/bin/env bash
# audit-textfile.sh — カーネル監査が有効か・見張りのルールが載っているかを
# node-exporter の textfile 形式で書く。
#
# 使い方（root で。auditctl -s は CAP_AUDIT_CONTROL を要る）:
#   scripts/audit-textfile.sh <出力先 .prom> [見張りの key ...]
#   例: scripts/audit-textfile.sh /var/lib/edr-drift/edr_audit.prom edr_dist
#
# deploy/drift-check/edr-drift-check.service が ExecStartPre=-+ で毎時起こす
# （drift の本体は持ち主の権限で動くので、この 1 本だけ root で走らせる）。
#
# 出す指標（警報は deploy/prometheus/rules/edr-infra-alerts.yml の edr_drift）:
#   kizashi_drift_audit_enabled                       1 = カーネル監査が有効 / 0 = 無効
#   kizashi_drift_audit_watch_present{key}            1 = その key のルールが載っている
#   kizashi_drift_audit_probe_ok                      1 = auditctl -s を読めた / 0 = 読めない
#                                                       （0 のときは上の 2 つを出さない）
#   kizashi_drift_audit_last_run_timestamp_seconds    最後に走った時刻（読めても読めなくても）
#
# ★なぜ要るか（実測 2026-10-16〜11-17、検証 EC2）:
# unattended-upgrades が systemd を更新して journald が再起動し、**同じ秒に**
# `CONFIG_CHANGE op=set audit_enabled=0` が出た。journald.conf(5) の `Audit=` は
# 「Defaults to off」—— 起動時にカーネル監査を**切る**。auditd は active のまま、
# `auditctl -l` にもルールが載ったままなので、`systemctl` でも `auditctl -l` でも
# 健全に見えた。/srv/downloads の見張り（edr_dist）は **32 日間 1 件も記録して
# いなかった**。見るべきは `auditctl -s` の `enabled` だけ。
#
# auditctl が無いホスト（auditd を入れていない）では何も書かず、前の出力も消す
# （入れていないホストで鳴らさない）。
#
# ★**auditctl そのものは起動しない。** 同じ問い合わせ（AUDIT_GET と
# AUDIT_LIST_RULES）を python3 の標準ライブラリで audit の netlink に直に送る。
# 毎時 `auditctl -s` と `auditctl -l` を起動していたら、それが検証サーバ自身の
# EDR に映り、「Security Tooling Enumeration or Tampering (Linux)」
# （`CommandLine|contains: auditctl -s / auditctl -l`）を **open のまま 623 件**
# 溜めていた（2026-12-15 実測）。ルールは緩めない —— 攻撃者が打つ `auditctl -l` を
# 見たいのは変わらないので、見張りの側が打たない形にする（bind-mount-drift.sh の
# `docker ps`、updater の SnapshotContainerHealth と同じ直し方）。
# auditctl の有無だけは今も「auditd を入れたホストか」の目印に使う（起動はしない）。
#
# 読み方は auditctl と同じ（カーネルの include/uapi/linux/audit.h）:
#   -s  AUDIT_GET(1000) の返す struct audit_status の 2 語目が enabled
#   -l  AUDIT_LIST_RULES(1013) が規則ごとに返す struct audit_rule_data の
#       文字列の欄のうち AUDIT_FILTERKEY(210) が key。1 つの規則に key が複数
#       あると 0x01 で繋がって 1 欄に入る（auditctl -l は -k を並べて出す）
set -u

# audit の netlink を読む（引数 status / rules）。標準出力は
#   status → "enabled N"（auditctl -s と同じ形の 1 行）
#   rules  → 載っている規則の key を 1 行に 1 つ
# 読めなければ理由を標準エラーに出して 0 以外で終わる。
read -r -d '' AUDIT_NETLINK_PY <<'PY'
import os, socket, struct, sys

NETLINK_AUDIT = 9
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLM_F_REQUEST, NLM_F_ACK = 1, 4
AUDIT_GET, AUDIT_LIST_RULES = 1000, 1013
AUDIT_MAX_FIELDS = 64
AUDIT_FILTERKEY = 210
KEY_SEPARATOR = "\x01"
# 値が「文字列の長さ」で、本体が buf に順に並ぶ欄（kernel/auditfilter.c の
# audit_krule_to_data と同じ並び）。これ以外の欄は数値で buf を使わない。
STRING_FIELDS = {13, 14, 15, 16, 17,       # AUDIT_SUBJ_USER .. AUDIT_SUBJ_CLR
                 19, 20, 21, 22, 23,       # AUDIT_OBJ_USER .. AUDIT_OBJ_LEV_HIGH
                 105, 107, 112,            # AUDIT_WATCH, AUDIT_DIR, AUDIT_EXE
                 AUDIT_FILTERKEY}
HDR = struct.Struct("=IHHII")              # struct nlmsghdr


def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def ask(msg_type):
    """要求を 1 つ送り、返ってきた (type, payload) を順に返す。

    ack と「本体の終わり」の両方が揃うまで読む。カーネルは返事を別の kthread
    から送ることがあり（kernel/audit.c の audit_send_reply）、ack と本体の
    どちらが先に来るかは決まっていない。本体の終わりは、AUDIT_GET なら
    AUDIT_GET の返事 1 通、AUDIT_LIST_RULES なら NLMSG_DONE。
    """
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
        s.settimeout(5)
        s.bind((0, 0))
        s.send(HDR.pack(HDR.size, msg_type, NLM_F_REQUEST | NLM_F_ACK, 1, 0))
    except OSError as e:
        die("audit の netlink を開けません: %s" % e)
    out, acked, done = [], False, False
    while not (acked and done):
        try:
            data = s.recv(65536)
        except socket.timeout:
            die("audit の netlink から返事がありません（5 秒）")
        except OSError as e:
            die("audit の netlink を読めません: %s" % e)
        off = 0
        while off + HDR.size <= len(data):
            length, typ, _flags, _seq, _pid = HDR.unpack_from(data, off)
            if length < HDR.size:
                break
            payload = data[off + HDR.size: off + length]
            off += (length + 3) & ~3
            if typ == NLMSG_ERROR:
                (err,) = struct.unpack_from("=i", payload, 0)
                if err != 0:
                    die("カーネルが断りました: %s" % os.strerror(-err))
                acked = True
            elif typ == NLMSG_DONE:
                done = True
            else:
                out.append((typ, payload))
                if typ == AUDIT_GET == msg_type:
                    done = True
    s.close()
    return out


def status():
    for typ, p in ask(AUDIT_GET):
        if typ == AUDIT_GET and len(p) >= 8:
            # struct audit_status { __u32 mask; __u32 enabled; ... }
            print("enabled %d" % struct.unpack_from("=I", p, 4)[0])
            return
    die("AUDIT_GET の返事に audit_status がありません")


def rules():
    arr = 4 * AUDIT_MAX_FIELDS
    fields_at = 12 + arr                   # flags, action, field_count, mask[64] の後ろ
    values_at = fields_at + arr
    buflen_at = values_at + 2 * arr        # values[64], fieldflags[64] の後ろ
    for typ, p in ask(AUDIT_LIST_RULES):
        if typ != AUDIT_LIST_RULES:
            continue
        if len(p) < buflen_at + 4:
            die("audit_rule_data が短すぎます（%d バイト）" % len(p))
        (count,) = struct.unpack_from("=I", p, 8)
        fields = struct.unpack_from("=%dI" % AUDIT_MAX_FIELDS, p, fields_at)
        values = struct.unpack_from("=%dI" % AUDIT_MAX_FIELDS, p, values_at)
        (buflen,) = struct.unpack_from("=I", p, buflen_at)
        buf = p[buflen_at + 4: buflen_at + 4 + buflen]
        pos = 0
        for i in range(min(count, AUDIT_MAX_FIELDS)):
            if fields[i] not in STRING_FIELDS:
                continue
            text = buf[pos: pos + values[i]]
            pos += values[i]
            if fields[i] == AUDIT_FILTERKEY:
                for k in text.decode("utf-8", "replace").split(KEY_SEPARATOR):
                    if k:
                        print(k)
        # ★知らない文字列の欄があると以降がずれる。ずれたまま「key が無い」と
        # 言わない（読めなかったことにする）。
        if pos != buflen:
            die("audit_rule_data の文字列の長さが合いません（%d / %d）" % (pos, buflen))


# 試験（scripts/tests/drift-self-noise.sh）は __name__ を変えて読み込み、ask を
# 差し替えて読み方だけを測る。
if __name__ == "__main__":
    {"status": status, "rules": rules}[sys.argv[1]]()
PY

out="${1:-}"
if [ -z "$out" ]; then
  echo "使い方: $0 <出力先 .prom> [見張りの key ...]" >&2
  exit 2
fi
shift
keys=("$@")

if ! command -v auditctl >/dev/null 2>&1; then
  echo "[audit] auditctl がありません（auditd 未導入）。書きません"
  rm -f "$out"
  exit 0
fi

status=$(python3 - status <<<"$AUDIT_NETLINK_PY" 2>&1)
rc=$?
enabled=$(printf '%s\n' "$status" | awk '$1 == "enabled" {print $2; exit}')
probe=1
if [ "$rc" -ne 0 ] || [ -z "$enabled" ]; then
  # 読めないのを「有効」とも「無効」とも書かない（enabled・watch の系列は出さない）。
  # 代わりに probe_ok=0 を書く。**一度も読めていないホストでも系列が立つ**ので、
  # EDRAuditProbeFailing が拾える（時刻だけで見ると、初回から読めないホストは
  # 系列が一度も立たず、永久に黙る —— PR #1974 のレビューで指摘）。
  echo "[audit] カーネル監査の状態（auditctl -s 相当）を読めません（rc=$rc）: $status" >&2
  probe=0
fi

m=""
add() { m+="$1"$'\n'; }
# HELP の文面は auditctl を起動していた頃のまま残す（読む中身は同じ問い合わせで、
# 出力を時刻の行以外 1 バイトも変えないため。2026-12-15 に検証 EC2 で突き合わせた）。
add "# HELP kizashi_drift_audit_probe_ok 1 if auditctl -s could be read on the last attempt."
add "# TYPE kizashi_drift_audit_probe_ok gauge"
add "kizashi_drift_audit_probe_ok $probe"
if [ "$probe" = 1 ]; then
  # enabled は 0 / 1 / 2（2 = 変更不可で有効）。有効かどうかだけを出す。
  ok=0
  [ "$enabled" = 1 ] || [ "$enabled" = 2 ] && ok=1
  echo "[audit] enabled=$enabled"
  # 読めなければ rules は空のまま（key は 0 と出る。旧実装で `auditctl -l` が
  # 落ちたときと同じく、EDRAuditWatchMissing が鳴る側に倒す）。
  rules=$(python3 - rules <<<"$AUDIT_NETLINK_PY") || {
    echo "[audit] 載っている規則（auditctl -l 相当）を読めません" >&2
    rules=""
  }
  add "# HELP kizashi_drift_audit_enabled 1 if kernel auditing is enabled (auditctl -s: enabled 1 or 2)."
  add "# TYPE kizashi_drift_audit_enabled gauge"
  add "kizashi_drift_audit_enabled $ok"
fi
if [ "$probe" = 1 ] && [ "${#keys[@]}" -gt 0 ]; then
  add "# HELP kizashi_drift_audit_watch_present 1 if an audit rule with this key is loaded (auditctl -l)."
  add "# TYPE kizashi_drift_audit_watch_present gauge"
  for k in "${keys[@]}"; do
    p=0
    printf '%s\n' "$rules" | grep -qxF -- "$k" && p=1
    echo "[audit] key=$k present=$p"
    add "kizashi_drift_audit_watch_present{key=\"$k\"} $p"
  done
fi
add "# HELP kizashi_drift_audit_last_run_timestamp_seconds Unix time the audit probe last ran (read or not; see probe_ok)."
add "# TYPE kizashi_drift_audit_last_run_timestamp_seconds gauge"
add "kizashi_drift_audit_last_run_timestamp_seconds $(date +%s)"

dir=$(dirname "$out")
tmp=$(mktemp "$dir/.edr_audit.XXXXXX") || { echo "一時ファイルを作れません: $dir" >&2; exit 1; }
printf '%s' "$m" >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$out"
[ "$probe" = 1 ] || exit 1
