#!/usr/bin/env bash
# 毎時の検査（deploy/drift-check）が、検証サーバ自身の EDR のルールに当たる
# コマンドを起動しないことを測る。
#
# ★なぜ要るか（2026-12-15、検証 EC2 の open のアラート 7,884 件のうち）:
#
#	Container and Orchestration Discovery      571 件  bind-mount-drift.sh の `docker ps`
#	Security Tooling Enumeration (Linux)       623 件  audit-textfile.sh の `auditctl -s` / `-l`
#
# どちらも見張り自身が鳴らしていた（#1894 の updater、#1926 の大量プロセス生成に続く型）。
# ルールは緩めず、道具の側を Docker Engine API／audit の netlink を直に読む形にした。
# この試験はそれが戻らないことを測る:
#
#	1. bind-mount-drift.sh は `docker ps` を起動しない。一覧は Engine API から読み、
#	   名前の選び方（先頭の / を落とす・--link の別名を飛ばす）と並びが docker ps と同じ
#	2. 一覧の後ろ（inspect・exec での突き合わせ）は前と同じ判定を出す
#	3. audit-textfile.sh は auditctl を起動しない（有無の目印にだけ使う）
#	4. netlink の返事の読み方（enabled・key・複数 key・文字列の欄の並び）が auditctl と同じ
#
# 本物の docker にも検証 EC2 にも触らない。docker は偽のコマンド、Engine API は
# 使い捨ての unix ソケットに立てた偽のサーバ、netlink は返事のバイト列を直に渡す。
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"

pass=0; fail=0
ok() { pass=$((pass+1)); echo "  ok   $1"; }
ng() { fail=$((fail+1)); echo "  NG   $1"; }
expect() { # <名前> <期待> <実際>
  if [ "$2" = "$3" ]; then ok "$1"; else ng "$1"; echo "       期待: $(printf '%q' "$2")"; echo "       実際: $(printf '%q' "$3")"; fi
}

T=$(mktemp -d)
srv_pid=""
cleanup() { [ -n "$srv_pid" ] && kill "$srv_pid" 2>/dev/null; rm -rf "$T"; }
trap cleanup EXIT

# ── 1・2. bind-mount-drift.sh ────────────────────────────────────────────
echo "scripts/bind-mount-drift.sh（docker ps を起動しない）"

# 偽の Engine API。docker ps と同じく新しい順で返す。
#   web  : 名前 1 つ
#   db   : 自分の名前の後ろに、--link で付いた別名（/web/db）を持つ
#   only : 別名しか無い形（docker CLI は全部を , で繋いで出す）
sock="$T/docker.sock"
cat >"$T/server.py" <<'PY'
import http.server, json, os, socket, socketserver, sys

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(os.environ["CALLS"], "a") as f:
            f.write(self.path + "\n")
        if self.path != "/containers/json":
            self.send_response(404); self.end_headers(); return
        body = json.dumps([
            {"Id": "1", "Names": ["/web"]},
            {"Id": "2", "Names": ["/db", "/web/db"]},
            {"Id": "3", "Names": ["/x/only", "/y/only"]},
        ]).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

class S(socketserver.UnixStreamServer):
    def get_request(self):
        req, _ = super().get_request()
        return req, ("local", 0)

S(sys.argv[1], H).serve_forever()
PY
CALLS="$T/api-calls" python3 "$T/server.py" "$sock" &
srv_pid=$!
for _ in $(seq 50); do [ -S "$sock" ] && break; sleep 0.1; done

# 偽の docker。呼ばれた引数を全部控える。web は /etc/app.conf を bind mount していて、
# コンテナ側の写しはホストと同じ。db は古い実体を掴んでいる（ずれ）。
mkdir -p "$T/bin" "$T/host" "$T/ctr/web" "$T/ctr/db"
echo "new" >"$T/host/app.conf"; cp "$T/host/app.conf" "$T/ctr/web/app.conf"; echo "old" >"$T/ctr/db/app.conf"
cat >"$T/bin/docker" <<FAKE
#!/usr/bin/env bash
echo "\$*" >>"$T/docker-calls"
case "\$1" in
  ps) echo "偽の docker: ps は呼ばれないはず" >&2; exit 0 ;;
  inspect)
    c="\$2"
    case "\$*" in
      *.Mounts*) [ -d "$T/ctr/\$c" ] && printf '%s|%s\n' "$T/host/app.conf" /etc/app.conf; exit 0 ;;
      *StartedAt*) echo 2026-12-15T00:00:00Z; exit 0 ;;
    esac ;;
  exec)
    c="\$2"; shift 2
    # sha256sum / stat を、そのコンテナの写しに向けて実行する
    args=(); for a in "\$@"; do [ "\$a" = /etc/app.conf ] && a="$T/ctr/\$c/app.conf"; args+=("\$a"); done
    exec "\${args[@]}" ;;
esac
exit 0
FAKE
chmod +x "$T/bin/docker"

out=$(PATH="$T/bin:$PATH" DOCKER_HOST="unix://$sock" DRIFT_PACE_SEC=0 bash "$root/scripts/bind-mount-drift.sh" 2>&1)
rc=$?
expect "ずれがあれば終了コード 1（前と同じ）" 1 "$rc"
expect "docker ps を 1 回も起動しない" 0 "$(grep -c '^ps' "$T/docker-calls" 2>/dev/null || true)"
expect "一覧は Engine API の GET /containers/json から読む" "/containers/json" "$(cat "$T/api-calls" 2>/dev/null)"
expect "inspect は docker ps の {{.Names}} と同じ名前・同じ並びで呼ぶ" \
  "web db x/only,y/only" "$(grep -E '^inspect [^ ]+ --format \{\{range \.Mounts' "$T/docker-calls" | awk '{print $2}' | tr '\n' ' ' | sed 's/ $//')"
grep -qE '^web +/etc/app.conf .* 一致$' <<<"$out" && ok "web は一致" || { ng "web は一致"; echo "$out"; }
grep -qE '^db +/etc/app.conf .* ★ずれ$' <<<"$out" && ok "db はずれ" || { ng "db はずれ"; echo "$out"; }
grep -q '突き合わせ 2 件 / ずれ 1 件 / 不明 0 件' <<<"$out" && ok "集計の行" || { ng "集計の行"; echo "$out"; }

out=$(PATH="$T/bin:$PATH" DOCKER_HOST="tcp://127.0.0.1:1" bash "$root/scripts/bind-mount-drift.sh" 2>&1); rc=$?
expect "DOCKER_HOST が unix:// でなければ読まずに 2（既定のソケットへ黙って繋ぎ替えない）" 2 "$rc"
out=$(PATH="$T/bin:$PATH" DOCKER_HOST="unix://$T/none.sock" bash "$root/scripts/bind-mount-drift.sh" 2>&1); rc=$?
expect "ソケットが無ければ 2（0 件を「ずれなし」と読まない）" 2 "$rc"

# ── 3. audit-textfile.sh は auditctl を起動しない ──────────────────────────
echo "scripts/audit-textfile.sh（auditctl を起動しない）"
cat >"$T/bin/auditctl" <<FAKE
#!/usr/bin/env bash
echo "\$*" >>"$T/auditctl-calls"
echo "enabled 1"
FAKE
chmod +x "$T/bin/auditctl"
# 試験の場では netlink は断られる（root でない・名前空間が違う）か、読めても
# 本物の状態になる。どちらでも auditctl が 1 回も呼ばれないことだけを測る。
PATH="$T/bin:$PATH" bash "$root/scripts/audit-textfile.sh" "$T/audit.prom" edr_dist >"$T/audit.out" 2>&1
expect "auditctl を 1 回も起動しない" 0 "$(cat "$T/auditctl-calls" 2>/dev/null | wc -l | tr -d ' ')"
grep -q '^kizashi_drift_audit_probe_ok [01]$' "$T/audit.prom" 2>/dev/null \
  && ok "probe_ok の系列は書く（読めても読めなくても）" || { ng "probe_ok の系列は書く"; cat "$T/audit.out"; }
# auditctl が無いホストでは何も書かない（前と同じ）。
echo stale >"$T/audit2.prom"
PATH="/usr/bin:/bin" bash -c 'command -v auditctl' >/dev/null 2>&1 && have_real=1 || have_real=0
if [ "$have_real" = 0 ]; then
  PATH="/usr/bin:/bin" bash "$root/scripts/audit-textfile.sh" "$T/audit2.prom" edr_dist >/dev/null 2>&1
  [ ! -e "$T/audit2.prom" ] && ok "auditctl が無いホストでは前の出力も消す" || ng "auditctl が無いホストでは前の出力も消す"
else
  ok "auditctl が無いホストの形（この場には本物があるので省略）"
fi

# ── 4. netlink の返事の読み方 ───────────────────────────────────────────
echo "scripts/audit-textfile.sh（netlink の返事の読み方）"
sed -n "/<<'PY'\$/,/^PY\$/p" "$root/scripts/audit-textfile.sh" | sed '1d;$d' >"$T/audit_netlink.py"
cat >"$T/parse_test.py" <<'PY'
import io, struct, sys, contextlib
src = open(sys.argv[1], encoding="utf-8").read()
ns = {"__name__": "under_test"}
exec(compile(src, "audit_netlink.py", "exec"), ns)

def rule(fields, extra=b""):
    """struct audit_rule_data を組む。fields: [(type, 数値 or bytes)]。
    bytes の欄は値を長さにして本体を buf に足す（カーネルと同じ）。
    extra は buf の後ろに足す余り（知らない文字列の欄があった形を作る）。"""
    f = [0] * 64; v = [0] * 64; buf = b""
    for i, (t, val) in enumerate(fields):
        f[i] = t
        if isinstance(val, bytes):
            v[i] = len(val); buf += val
        else:
            v[i] = val
    buf += extra
    return (struct.pack("=III", 0, 1, len(fields)) + struct.pack("=64I", *([0] * 64))
            + struct.pack("=64I", *f) + struct.pack("=64I", *v) + struct.pack("=64I", *([0] * 64))
            + struct.pack("=I", len(buf)) + buf)

def run(fn, replies):
    ns["ask"] = lambda _t: replies
    out = io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            ns[fn]()
        except SystemExit as e:
            code = e.code or 0
    return code, out.getvalue()

status = struct.pack("=10I", 0x7f, 1, 1, 1234, 0, 8192, 0, 0, 0, 0)
print("status|%d|%s" % run("status", [(1000, status)]))
print("status2|%d|%s" % run("status", [(1000, struct.pack("=10I", 0, 2, 0, 0, 0, 0, 0, 0, 0, 0))]))
print("status_none|%d|%s" % run("status", []))

W, PERM, DIR, EXE, UID, ARCH, KEY, OBJ_TYPE = 105, 106, 107, 112, 0, 11, 210, 21
r1 = rule([(W, b"/srv/downloads"), (PERM, 2), (KEY, b"edr_dist")])
# key 複数（0x01 区切り）・exe・dir・SELinux の文字列・数値の欄が混ざる
r2 = rule([(ARCH, 0xc000003e), (EXE, b"/usr/bin/true"), (UID, 0), (DIR, b"/tmp/p"),
           (OBJ_TYPE, b"shadow_t"), (KEY, b"multi_a\x01multi_b")])
r3 = rule([(ARCH, 0xc000003e), (KEY, b"edr_dist_suffix")])
print("rules|%d|%s" % run("rules", [(1013, r1), (1013, r2), (1013, r3)]))
print("rules_empty|%d|%s" % run("rules", []))
# 知らない文字列の欄があった形（buf に読み残しが出る）
print("rules_bad|%d|%s" % run("rules", [(1013, rule([(W, b"/a"), (KEY, b"k")], extra=b"zz"))]))
PY
res=$(python3 "$T/parse_test.py" "$T/audit_netlink.py" 2>&1)
line() { grep "^$1|" <<<"$res" | head -1; }
expect "enabled=1 を読む" "status|0|enabled 1" "$(line status)"
expect "enabled=2（変更不可で有効）を読む" "status2|0|enabled 2" "$(line status2)"
expect "返事に audit_status が無ければ失敗（有効とも無効とも言わない）" "status_none|1|" "$(line status_none)"
keys=$(sed -n '/^rules|/,/^rules_empty|/p' <<<"$res" | sed '$d' | sed 's/^rules|0|//')
expect "key を規則ごとに読み、複数 key は分け、数値の欄は飛ばす" \
  "edr_dist multi_a multi_b edr_dist_suffix" "$(echo $keys)"
expect "規則が無ければ key は無し（失敗ではない）" "rules_empty|0|" "$(line rules_empty)"
expect "文字列の長さが合わなければ失敗（ずれたまま「key が無い」と言わない）" "rules_bad|1|" "$(line rules_bad | sed 's/|k$/|/')"
# key の照合は完全一致（edr_dist_suffix があっても edr は載っていない）
printf '%s\n' edr_dist_suffix | grep -qxF -- edr && ng "key は完全一致で照合する" || ok "key は完全一致で照合する"

echo
if [ "$fail" -eq 0 ]; then
  echo "$pass 件すべて意図どおりです"
  exit 0
fi
echo "$fail 件が意図と違います（$pass 件は通りました）"
exit 1
