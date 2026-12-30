#!/usr/bin/env bash
# 配布ディレクトリ /srv/downloads への手置きを検知する sev8（P1-19）を、
# 変更記録（/var/log/edr-changes.log）と突き合わせて並べる。**報告だけ。閉じない。**
#
# 検証 EC2 の上で動く。手元からは SSM で送る:
#
#   SSM_COMMENT="<名前> 配布警報の照合" scripts/verify-ec2.sh --script scripts/dist-alert-reconcile.sh
#   … --script scripts/dist-alert-reconcile.sh --all --days 60    # 閉じたものも
#   bash scripts/dist-alert-reconcile.sh --self-test                # 照合の規則だけを手元で試す
#
# 終了コード: 0 = 説明のつかない警報なし、3 = 記録なし・パス不明・監査との食い違いが
#             1 件以上、2 = 引数の誤り
#
# 各警報に、変更記録（申告）と auditd の記録（実体：書いたプログラム・ログインの有無・
# ホストかコンテナか）を並べる。監査を読むには root が要る（sudo -n。読めなければ
# 「監査 －」と出して照合はする）。監査が切れていた期間（2026-10-16〜11-17、#1974）と
# 保持期間（8MB×5）より前は「監査 －」になる。
#
# ## 自動で閉じない理由
#
# /srv/downloads に書ける者は、変更記録にも書ける（edr-changes.log は
# `-g ubuntu` の 0664）。記録を根拠に自動で閉じると「置いて、記録を足して、
# 警報が消える」が成り立つ。だから**並べるところまで**にして、閉じるのは人
# （docs/debt/P1.md の P1-19）。偽の行を足されたときに見抜く材料が auditd の記録で、
# 変更記録が via=ssm なのにログインセッションの書き込みだった、監査に書き込みが
# 無い、を「監査 ✗」として出す。
#
# ## 照合の規則（2026-11-17、27 件を手で照合したときの規則をそのまま書いた）
#
# 記録は 3 つの形で書かれる。`target=dist:` だけを見ると .staged/ への配置を
# 取りこぼす（2026-11-10、それで「説明のつかない 14 件」と一度誤った）:
#
#	target=dist:/srv/downloads                  直下への昇格。配下のどのパスにも当たる
#	target=file:/srv/downloads/.staged/<版>/…   署名待ちの置き場。その版のディレクトリ配下に当たる
#	target=svc:downloads                        配下のどのパスにも当たる
#
# 記録は作業の**完了時に 1 行**書かれるので、警報より**後**に来るのが普通。
# 多段の置き換えでは 13 分後になった例がある（1.4.36）。既定の窓は前 2 分・後 20 分。
# 差が 2 分を超えたものは「差が大きい」と出す —— 同じ確度で並べない。
#
# ★ 記録が見つかっても、それは「誰かがそう書いた」だけである。署名済みの一覧
# （release.json）にあるハッシュと実物の突き合わせは、この道具はしない。
set -euo pipefail

mode=open
days=30
self_test=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --all) mode=all ;;
    --days) days="$2"; shift ;;
    --self-test) self_test=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "不明な引数: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$days" =~ ^[0-9]+$ ]] || { echo "--days は整数: $days" >&2; exit 2; }

PY=$(cat <<'PYEOF'
import sys, re, datetime as dt

BEFORE = dt.timedelta(minutes=2)
AFTER = dt.timedelta(minutes=20)
TIGHT = dt.timedelta(minutes=2)

def parse_ts(s):
    s = s.strip().replace("T", " ").rstrip("Z")
    s = re.sub(r"\+00(:00)?$", "", s)
    s = s.split(".")[0]
    return dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S")

FULL, NAME_ONLY = 2, 1

def covers(target, path):
    """記録の target が、警報のパスを説明できるか。

    FULL       パスが記録の範囲に入る
    NAME_ONLY  直下のファイルを差し替えた記録で、警報は一時ディレクトリ
               （/srv/downloads/.swap-tmp-*/ など）の同じ名前。差し替えの途中で
               鳴った形だが、名前しか合っていないので別に出す（10-28 の 1 件）
    0          説明できない
    """
    if target.startswith("dist:/srv/downloads") or target == "svc:downloads":
        return FULL if (path.startswith("/srv/downloads/") or path == "/srv/downloads") else 0
    if target.startswith("file:"):
        t = target[len("file:"):]
        m = re.match(r"(/srv/downloads/\.staged/[^/]+/)", t)
        if m:
            return FULL if path.startswith(m.group(1)) else 0
        # .staged 以外の file: は、書かれたパスそのものか、その {…}/+ の連結の先頭
        head = re.split(r"[{+]", t)[0].rstrip("/")
        if not head or "/" not in head:
            return 0
        if path.startswith(head):
            return FULL
        hd, hn = head.rsplit("/", 1)
        if hd == "/srv/downloads" and path.startswith("/srv/downloads/.") and path.rsplit("/", 1)[-1] == hn:
            return NAME_ONLY
    return 0

def parse_log(lines):
    out = []
    for ln in lines:
        f = ln.rstrip("\n").split("\t")
        if len(f) < 4:
            continue
        kv = {}
        for x in f[1:]:
            if "=" in x:
                k, v = x.split("=", 1)
                kv[k] = v
        tgt = kv.get("target", "")
        if not (tgt.startswith("dist:") or tgt.startswith("file:/srv/downloads") or tgt == "svc:downloads"):
            continue
        try:
            ts = parse_ts(f[0])
        except ValueError:
            continue
        out.append((ts, kv.get("by", "?"), tgt, kv.get("why", ""), kv.get("via", "")))
    return out

# ── auditd（/srv/downloads の見張り key=edr_dist）との突き合わせ ─────────────
#
# 変更記録は書き手の申告で、/srv/downloads に書ける者は記録にも書ける。auditd の
# 記録は本人が偽れない（root でも auditctl を止めない限り）ので、書き手の実体を
# 並べる。実測 (2026-10-14、検証 EC2) の形:
#
#	ホストで SSM から   auid=4294967295 exe="/usr/bin/install"  name="/srv/downloads/…"
#	ホストでログインから auid=1000 AUID="ubuntu" exe="/usr/bin/cp"
#	コンテナの中から     subj_apparmor=docker-default、name は "/downloads/…"
#	                     （api-server も docker run の releasegen もこの形）
#
# SSM のコマンドはログインセッションを持たないので auid は unset。変更記録が
# via=ssm なのに auid が付いていれば、**記録と実体が食い違う**。
#
# ★2026-10-16〜11-17 はカーネル監査が切れていて記録が無い（journald の再起動。
# #1974）。CONFIG_CHANGE の audit_enabled から無効の期間を出し、そこは「無効」と書く。

AUDIT_WIN = dt.timedelta(minutes=2)
UNSET = "4294967295"

def _audit_kv(line):
    kv = {}
    for m in re.finditer(r'(\w+)=("([^"]*)"|\S+)', line):
        kv.setdefault(m.group(1), m.group(3) if m.group(3) is not None else m.group(2))
    return kv

def _decode_name(raw):
    # 特殊な文字を含む名前は auditd が 16 進で書く（引用符なし）
    if raw.startswith('"'):
        return raw.strip('"')
    if re.fullmatch(r"[0-9A-Fa-f]+", raw) and len(raw) % 2 == 0:
        try:
            return bytes.fromhex(raw).decode("utf-8", "replace")
        except ValueError:
            return raw
    return raw

def _host_path(name, cwd):
    if not name.startswith("/"):
        name = (cwd.rstrip("/") + "/" + name) if cwd else name
    if name == "/downloads" or name.startswith("/downloads/"):
        name = "/srv" + name
    return name

def parse_audit(lines):
    """戻り値: (書き込みの一覧, 監査の有効/無効の変化, 記録の最古時刻)"""
    by_serial = {}
    changes = []
    syscall_ts = []
    oldest = None
    for ln in lines:
        m = re.search(r"msg=audit\((\d+)\.(\d+):(\d+)\)", ln)
        if not m:
            continue
        ts = dt.datetime.fromtimestamp(int(m.group(1)), dt.timezone.utc).replace(tzinfo=None)
        if oldest is None or ts < oldest:
            oldest = ts
        if "type=CONFIG_CHANGE" in ln:
            e = re.search(r"audit_enabled=(\d+)", ln)
            if e:
                changes.append((ts, e.group(1) != "0"))
            continue
        if ln.startswith("type=SYSCALL"):
            syscall_ts.append(ts)
        # 鍵は「時刻＋通し番号」。通し番号だけだと、再起動などで振り直された別の
        # ファイルの記録と混ざる（audit.log.4 と audit.log を一緒に読むので）
        key = "%s.%s:%s" % (m.group(1), m.group(2), m.group(3))
        by_serial.setdefault(key, (ts, []))[1].append(ln)
    # ★監査を有効に戻した操作（auditctl -e 1）は CONFIG_CHANGE に残らない
    # （実測 2026-11-17: 無効にした 10-16 の 1 行だけがあり、戻した 15:59 の行は
    # 無かった）。SYSCALL の記録は有効なときにしか出ないので、無効の後に最初に
    # 出た SYSCALL を「その時点から有効」とみなす。
    syscall_ts.sort()
    for cts, en in sorted(changes):
        if en:
            continue
        later = [s for s in syscall_ts if s > cts]
        if later:
            changes.append((later[0], True))
    writes = []
    for serial, (ts, lns) in by_serial.items():
        sc = [l for l in lns if l.startswith("type=SYSCALL")]
        if not sc or 'key="edr_dist"' not in sc[0]:
            continue
        kv = _audit_kv(sc[0])
        cwd = ""
        for l in lns:
            if l.startswith("type=CWD"):
                c = re.search(r"cwd=(\"[^\"]*\"|\S+)", l)
                cwd = _decode_name(c.group(1)) if c else ""
        container = any("subj_apparmor=docker-default" in l for l in lns)
        paths = []
        for l in lns:
            if not l.startswith("type=PATH") or "nametype=PARENT" in l:
                continue
            n = re.search(r" name=(\"[^\"]*\"|\S+)", l)
            if n and n.group(1) != "(null)":
                paths.append(_host_path(_decode_name(n.group(1)), cwd))
        writes.append({
            "ts": ts, "auid": kv.get("auid", ""), "AUID": kv.get("AUID", ""),
            "exe": kv.get("exe", ""), "ok": kv.get("success", "") == "yes",
            "container": container, "paths": paths,
        })
    changes.sort()
    return writes, changes, oldest

def audit_enabled_at(ts, changes):
    """その時刻に監査が有効だったか。変化の記録より前は不明（None）。"""
    state = None
    for cts, en in changes:
        if cts <= ts:
            state = en
        else:
            break
    return state

def audit_lookup(alert_ts, path, writes):
    """警報のパスへの**成功した**書き込みを前後 2 分で探す。同じパスが無ければ
    同じディレクトリ。戻り値: (近い順の候補, "exact" / "dir" / None)。

    失敗した syscall（success=no）は候補にしない。書けていないものを書き手として
    並べると、近い失敗が本当の書き手を隠す（PR #1977 のレビューで指摘）。"""
    near = [w for w in writes if w["ok"] and abs(w["ts"] - alert_ts) <= AUDIT_WIN]
    key = lambda w: abs(w["ts"] - alert_ts)
    exact = [w for w in near if path in w["paths"]]
    if exact:
        return sorted(exact, key=key), "exact"
    d = path.rsplit("/", 1)[0] + "/"
    same_dir = [w for w in near if any(p.startswith(d) for p in w["paths"])]
    if same_dir:
        return sorted(same_dir, key=key), "dir"
    return [], None

def describe_writer(w):
    who = "ログインなし（SSM・デーモン）" if w["auid"] == UNSET else "ログイン %s(auid=%s)" % (w["AUID"] or "?", w["auid"])
    where = "コンテナ" if w["container"] else "ホスト"
    return "%s %s exe=%s" % (where, who, w["exe"])

def audit_verdict(alert_ts, path, rec_via, audit):
    """戻り値: (印, 説明)。印は ok / warn / bad / skip。"""
    if audit is None:
        return "skip", "監査記録を読めない（sudo 不可か auditd 未導入）"
    writes, changes, oldest = audit
    if oldest is None or alert_ts < oldest - AUDIT_WIN:
        return "skip", "監査記録の保持期間外"
    if audit_enabled_at(alert_ts, changes) is False:
        return "skip", "監査が無効だった期間（記録なし。#1974）"
    if not path:
        return "skip", "警報のパスが読めないので照合しない"
    cands, how = audit_lookup(alert_ts, path, writes)
    if not cands:
        return "bad", "監査に該当する書き込みが無い（前後 2 分）← 要確認"
    sfx = "" if how == "exact" else "（同じディレクトリ）"
    # 食い違いは「いちばん近い 1 件」ではなく候補の**どれか**で見る。SSM の書き込みが
    # 近くにあっても、ログインセッションの書き込みが混ざっていれば見落とさない
    if rec_via == "ssm":
        login = [c for c in cands if c["auid"] != UNSET]
        if login:
            return "bad", describe_writer(login[0]) + sfx + " ← 記録は via=ssm だがログインセッションの書き込み"
    w = cands[0]
    desc = describe_writer(w) + sfx
    if w["container"] and w["exe"] == "/api-server":
        return "warn", desc + " ← api の配置（このルールは除外しているはず）"
    return "ok", desc

def match(alert_ts, path, records):
    best = None
    for ts, by, tgt, why, via in records:
        d = ts - alert_ts
        if d < -BEFORE or d > AFTER:
            continue
        lvl = covers(tgt, path)
        if not lvl:
            continue
        # 範囲に入る記録を、名前だけ合う記録より優先する
        if best is None or (lvl, -abs(d)) > (best[5], -abs(best[0])):
            best = (d, ts, by, tgt, why, lvl, via)
    return best

def fmt_delta(d):
    s = int(d.total_seconds())
    return ("+" if s >= 0 else "-") + str(abs(s)) + "s"

AUDIT_MARK = {"ok": "監査 ✓", "warn": "監査 △", "bad": "監査 ✗", "skip": "監査 －"}

def report(alert_rows, log_lines, audit=None):
    records = parse_log(log_lines)
    n = ok = loose = none = 0
    abad = 0
    # 警報ごとに 1 件。記録なしと監査の食い違いは同じ警報に重なりうる（PR #1978 の指摘）
    unexplained = 0
    for row in alert_rows:
        f = row.rstrip("\n").split("|")
        if len(f) < 5:
            continue
        aid, ts_s, status, proc, path = [x.strip() for x in f[:5]]
        n += 1
        ts = parse_ts(ts_s)
        m = match(ts, path, records)
        head = "%s  %s  %-8s %-8s %s" % (ts.strftime("%m-%d %H:%M:%S"), aid[:8], status, proc or "?", path or "(パス不明)")
        if not path:
            none += 1
            print(head)
            print("    ✗ 警報のパスが読めない（events が保持期間を過ぎた可能性）。手で確かめること")
        elif m is None:
            none += 1
            print(head)
            print("    ✗ 記録なし（前 2 分・後 20 分に、このパスを説明する行が無い）← 要確認")
        else:
            d, rts, by, tgt, why, lvl, via = m
            if lvl == NAME_ONLY:
                tag = "△ 名前だけ一致（一時ディレクトリ）"
            elif abs(d) > TIGHT:
                tag = "△ 差が大きい"
            else:
                tag = "✓"
            if tag == "✓":
                ok += 1
            else:
                loose += 1
            print(head)
            print("    %s %s  記録 %s by=%s target=%s" % (tag, fmt_delta(d), rts.strftime("%m-%d %H:%M:%S"), by, tgt[:90]))
            if why:
                print("       why=%s" % why[:110])
        rec_via = m[6] if m else ""
        # 監査とは**イベントの時刻**で突き合わせる。警報の created_at は検知の処理が
        # 遅れた分だけ後ろにずれる（engine.go は CreatedAt=time.Now() と EventTime を
        # 別に持つ）。イベントが引けないときだけ警報の時刻で代える（PR #1977 の指摘）
        ev_ts = ts
        if len(f) >= 6 and f[5].strip():
            try:
                ev_ts = parse_ts(f[5])
            except ValueError:
                pass
        mark, msg = audit_verdict(ev_ts, path, rec_via, audit)
        if mark == "bad":
            abad += 1
        if not path or m is None or mark == "bad":
            unexplained += 1
        print("    %s %s" % (AUDIT_MARK[mark], msg))
    print()
    print("警報 %d 件: 記録と近い %d / 差が大きい・名前だけ %d / 記録なし・読めない %d" % (n, ok, loose, none))
    print("監査（auditd）: 食い違い・該当なし %d" % abad)
    if n == 0:
        print("（対象の警報はありません）")
    print("★ この道具は閉じない。閉じるのは人（docs/debt/P1.md P1-19）。記録は書き手の申告で、ハッシュは見ていない")
    # 機械が読む 1 行（scripts/dist-reconcile-textfile.sh が毎時これを textfile にする）。
    # 人向けの行の文言を変えても壊れないよう、欄の名前で読ませる。
    print(summary_line(n, none, abad, unexplained, audit is not None))
    return none + abad

def summary_line(n, none, abad, unexplained, audit_read):
    return ("集計\talerts=%d\tno_record=%d\taudit_bad=%d\tunexplained=%d\taudit_read=%d"
            % (n, none, abad, unexplained, 1 if audit_read else 0))

def self_test():
    log = [
        "2026-11-17T11:51:40Z\tby=a\tvia=ssm\ttarget=dist:/srv/downloads\tchange=x\twhy=1.4.46 を配布",
        "2026-11-02T08:42:31Z\tby=b\tvia=ssm\ttarget=file:/srv/downloads/.staged/1.4.36/{edr-agent-linux-amd64-ebpf,.sha256}\tchange=x",
        "2026-11-02T02:10:22Z\tby=c\tvia=ssm\ttarget=file:/srv/downloads/.staged/1.4.35/edr-agent-linux-amd64-ebpf+.sha256+release.json\tchange=x",
        "2026-11-02T02:09:00Z\tby=d\tvia=ssm\ttarget=env:API_IMAGE_TAG\tchange=x",
        "2026-10-28T16:05:24Z\tby=e\tvia=ssm\ttarget=file:/srv/downloads/edr-agent-linux-amd64-ebpf+.sha256+release.json+.sig\tchange=x",
    ]
    rec = parse_log(log)
    assert len(rec) == 4, rec
    T = parse_ts
    cases = [
        # (警報時刻, パス, 当たる記録の by か None)
        ("2026-11-17 11:51:37", "/srv/downloads/edr-agent-linux-amd64-ebpf", "a"),          # 3 秒差
        ("2026-11-02 08:29:44", "/srv/downloads/.staged/1.4.36/release.json", "b"),         # 767 秒差（多段）
        ("2026-11-02 02:07:03", "/srv/downloads/.staged/1.4.35/edr-agent-linux-amd64-ebpf", "c"),
        ("2026-11-02 02:07:03", "/srv/downloads/.staged/1.4.36/x", None),                   # 版が違う
        ("2026-11-17 11:20:00", "/srv/downloads/edr-agent-linux-amd64", None),              # 窓の外（31 分前）
        ("2026-11-17 11:53:00", "/srv/downloads/x", "a"),                                   # 記録が 80 秒前（前 2 分の内）
        ("2026-11-17 11:55:00", "/srv/downloads/x", None),                                  # 記録が 3 分以上前
        ("2026-11-17 11:51:37", "/etc/passwd", None),                                       # 配下でない
        ("2026-10-28 16:04:38", "/srv/downloads/.swap-tmp-1028932/edr-agent-linux-amd64-ebpf", "e"),  # 名前だけ
        ("2026-10-28 16:04:38", "/srv/downloads/.swap-tmp-1028932/other", None),            # 名前も違う
        ("2026-10-28 16:04:38", "/srv/downloads/edr-agent-linux-amd64-ebpf", "e"),          # 範囲に入る
    ]
    bad = 0
    for ts, path, want in cases:
        m = match(T(ts), path, rec)
        got = m[2] if m else None
        if got != want:
            bad += 1
            print("NG %s %s: got=%s want=%s" % (ts, path, got, want))
    assert match(T("2026-10-28 16:04:38"), "/srv/downloads/.swap-tmp-1/edr-agent-linux-amd64-ebpf", rec)[5] == NAME_ONLY
    assert match(T("2026-10-28 16:04:38"), "/srv/downloads/edr-agent-linux-amd64-ebpf", rec)[5] == FULL
    assert covers("svc:downloads", "/srv/downloads/a")
    assert not covers("dist:/srv/downloads", "/srv/downloadsX/a")
    bad += audit_self_test()
    print("self-test: %d/%d ok（＋監査の場合分け）" % (len(cases) - bad, len(cases)))
    return bad

def audit_self_test():
    """実測の形（2026-10-14、検証 EC2 の audit.log）で監査の照合を試す。"""
    E = lambda s: int(dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).timestamp())
    def rec(ts, serial, auid, exe, names, cwd="/home/ubuntu", container=False, ok=True):
        t = E(ts)
        au = "unset" if auid == UNSET else "ubuntu"
        out = ['type=SYSCALL msg=audit(%d.100:%d): arch=c000003e syscall=257 success=%s exit=4 '
               'auid=%s uid=0 ses=1 comm="x" exe="%s" subj=? key="edr_dist"\x1dARCH=x86_64 AUID="%s" UID="root"'
               % (t, serial, "yes" if ok else "no", auid, exe, au)]
        if container:
            out.append("type=UNKNOWN[1420] msg=audit(%d.100:%d): subj_apparmor=docker-default" % (t, serial))
        out.append('type=CWD msg=audit(%d.100:%d): cwd="%s"' % (t, serial, cwd))
        out.append('type=PATH msg=audit(%d.100:%d): item=0 name="/srv/downloads/" nametype=PARENT' % (t, serial))
        for i, n in enumerate(names, 1):
            out.append("type=PATH msg=audit(%d.100:%d): item=%d name=%s nametype=CREATE" % (t, serial, i, n))
        return out
    lines = []
    lines += ["type=CONFIG_CHANGE msg=audit(%d.000:1): op=set audit_enabled=1 old=0 auid=1000" % E("2026-10-01 00:00:00")]
    lines += rec("2026-10-14 03:00:05", 10, UNSET, "/usr/bin/install", ['"/srv/downloads/edr-agent-linux-amd64"'])
    lines += rec("2026-10-14 04:00:05", 11, "1000", "/usr/bin/cp", ['"/srv/downloads/release.json"'])
    lines += rec("2026-10-14 05:00:05", 12, UNSET, "/tmp/go-build1/b001/exe/releasegen", ['"/downloads/release.json"'], cwd="/src/server", container=True)
    lines += rec("2026-10-14 06:00:05", 13, UNSET, "/usr/bin/tee", ['"release.json.sig"'], cwd="/srv/downloads")
    # 16 進で書かれた名前（空白を含む）: "/srv/downloads/a b"
    lines += rec("2026-10-14 07:00:05", 14, UNSET, "/usr/bin/cp", ["2F7372762F646F776E6C6F6164732F612062"])
    # 失敗した syscall（success=no）は書き手にしない。近い失敗が遠い成功を隠さないこと
    lines += rec("2026-10-14 09:00:05", 15, "1000", "/usr/bin/cp", ['"/srv/downloads/f"'])
    lines += rec("2026-10-14 09:00:07", 16, UNSET, "/usr/bin/install", ['"/srv/downloads/f"'], ok=False)
    # 近い SSM の書き込みと、少し遠いログインの書き込みが混ざる
    lines += rec("2026-10-14 10:00:06", 17, UNSET, "/usr/bin/install", ['"/srv/downloads/g"'])
    lines += rec("2026-10-14 10:01:00", 18, "1000", "/usr/bin/cp", ['"/srv/downloads/g"'])
    # 失敗しかない
    lines += rec("2026-10-14 11:00:05", 19, UNSET, "/usr/bin/install", ['"/srv/downloads/h"'], ok=False)
    lines += ["type=CONFIG_CHANGE msg=audit(%d.000:2): op=set audit_enabled=0 old=1 auid=4294967295" % E("2026-10-16 06:50:14")]
    # 戻した操作は CONFIG_CHANGE に残らない（実測）。最初の SYSCALL で有効とみなす
    lines += ['type=SYSCALL msg=audit(%d.000:3): arch=c000003e syscall=59 success=yes auid=1000 exe="/usr/bin/sudo" key=(null)' % E("2026-11-17 15:59:41")]
    # 通し番号の振り直し: 別ファイルに同じ番号 10 の記録がある（混ざらないこと）
    lines += ['type=SYSCALL msg=audit(%d.500:10): arch=c000003e syscall=59 success=yes auid=4294967295 exe="/usr/bin/true" key=(null)' % E("2026-11-17 16:10:00")]
    # 本番と同じく、一度ファイルの中身（改行区切りの 1 つの文字列）にしてから割る。
    # 行の中の \x1d を splitlines() で割ると利用者名が落ちる（その退行を捕まえる）
    audit = parse_audit("\n".join(lines).split("\n"))
    if any("\x1d" not in l for l in lines if l.startswith("type=SYSCALL") and 'key="edr_dist"' in l):
        print("NG audit: 試験の記録に実物の区切り \\x1d が無い")
        return 1
    T = parse_ts
    cases = [
        # (警報時刻, パス, 記録の via, 期待する印)
        ("2026-10-14 03:00:07", "/srv/downloads/edr-agent-linux-amd64", "ssm", "ok"),    # SSM・ホスト・install
        ("2026-10-14 04:00:07", "/srv/downloads/release.json", "ssm", "bad"),            # 記録は ssm、実体はログイン
        ("2026-10-14 04:00:07", "/srv/downloads/release.json", "ssh", "ok"),             # 記録が ssh なら食い違わない
        ("2026-10-14 05:00:07", "/srv/downloads/release.json", "ssm", "ok"),             # コンテナの /downloads → /srv/downloads
        ("2026-10-14 06:00:07", "/srv/downloads/release.json.sig", "ssm", "ok"),         # 相対名は cwd で補う
        ("2026-10-14 07:00:07", "/srv/downloads/a b", "ssm", "ok"),                      # 16 進の名前
        ("2026-10-14 08:00:00", "/srv/downloads/x", "ssm", "bad"),                       # 監査に書き込みが無い
        ("2026-10-14 09:00:07", "/srv/downloads/f", "ssm", "bad"),                       # 近い失敗に隠されない
        ("2026-10-14 10:00:06", "/srv/downloads/g", "ssm", "bad"),                       # ログインが混ざれば食い違い
        ("2026-10-14 10:00:06", "/srv/downloads/g", "ssh", "ok"),
        ("2026-10-14 11:00:05", "/srv/downloads/h", "ssm", "bad"),                       # 失敗しかない＝書き込み無し
        ("2026-10-14 03:05:00", "/srv/downloads/edr-agent-linux-amd64", "ssm", "bad"),   # 窓（前後 2 分）の外
        ("2026-11-01 00:00:00", "/srv/downloads/x", "ssm", "skip"),                      # 監査が無効だった期間
        ("2026-11-17 15:59:00", "/srv/downloads/x", "ssm", "skip"),                      # 戻す直前はまだ無効
        ("2026-11-17 16:30:00", "/srv/downloads/x", "ssm", "bad"),                       # 戻った後は照合する
        ("2026-09-01 00:00:00", "/srv/downloads/x", "ssm", "skip"),                      # 保持期間外
    ]
    bad = 0
    for ts, path, via, want in cases:
        got = audit_verdict(T(ts), path, via, audit)[0]
        if got != want:
            bad += 1
            print("NG audit %s %s via=%s: got=%s want=%s" % (ts, path, via, got, want))
    if audit_verdict(T("2026-10-14 03:00:07"), "/srv/downloads/x", "ssm", None)[0] != "skip":
        bad += 1
        print("NG audit: 監査を読めないときは skip")
    w = [x for x in audit[0] if x["exe"] == "/usr/bin/cp" and x["auid"] == "1000" and x["paths"] == ["/srv/downloads/release.json"]]
    if len(w) != 1 or w[0]["AUID"] != "ubuntu" or "ログイン ubuntu" not in describe_writer(w[0]):
        bad += 1
        print("NG audit: ログインの利用者名を読めない: %r" % w)
    if len([x for x in audit[0] if x["exe"] == "/usr/bin/install" and x["paths"] == ["/srv/downloads/edr-agent-linux-amd64"]]) != 1:
        bad += 1
        print("NG audit: 通し番号が同じ別の記録と混ざった")
    # 警報が検知の遅れで 5 分後に作られても、イベントの時刻で突き合わせる
    log = ["2026-10-14T03:05:03Z\tby=a\tvia=ssm\ttarget=dist:/srv/downloads\tchange=x"]
    late = "a1|2026-10-14 03:05:00|open|install|/srv/downloads/edr-agent-linux-amd64|2026-10-14 03:00:06"
    nolate = "a2|2026-10-14 03:05:00|open|install|/srv/downloads/edr-agent-linux-amd64|"
    import io, contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        r_late = report([late], log, audit)
        r_nolate = report([nolate], log, audit)
    if r_late != 0 or r_nolate != 1:
        bad += 1
        print("NG audit: イベントの時刻で突き合わせていない: late=%d nolate=%d" % (r_late, r_nolate))
    # 集計行: 記録なし 1・監査の食い違い 0・監査を読めた、を欄で出す
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        report([nolate], log, audit)
        report([nolate], log, None)
        # 記録も監査の書き込みも無い 1 件は、unexplained では 1 件（2 件に数えない）
        both = "a3|2026-10-14 08:00:00|open|install|/srv/downloads/x|2026-10-14 08:00:00"
        report([both, nolate], log, audit)
    sums = [l for l in buf.getvalue().split("\n") if l.startswith("集計\t")]
    want = ["集計\talerts=1\tno_record=0\taudit_bad=1\tunexplained=1\taudit_read=1",
            "集計\talerts=1\tno_record=0\taudit_bad=0\tunexplained=0\taudit_read=0",
            "集計\talerts=2\tno_record=1\taudit_bad=2\tunexplained=2\taudit_read=1"]
    if sums != want:
        bad += 1
        print("NG audit: 集計行が違う: %r" % sums)
    print("audit self-test: %d/%d ok" % (len(cases) - bad, len(cases)))
    return bad

if __name__ == "__main__":
    if sys.argv[1] == "--self-test":
        sys.exit(1 if self_test() else 0)
    alerts = open(sys.argv[1], encoding="utf-8").read().splitlines()
    try:
        logl = open(sys.argv[2], encoding="utf-8", errors="replace").read().splitlines()
    except FileNotFoundError:
        print("変更記録が読めません: %s" % sys.argv[2])
        logl = []
    audit = None
    if len(sys.argv) > 3 and sys.argv[3] != "-":
        # ★splitlines() は使わない。auditd の ENRICHED 形式は、生の欄と解決済みの欄
        # （AUID="ubuntu" など）を \x1d で区切るが、splitlines() は \x1d を改行と
        # みなして割り、利用者名を別の行に落とす（2026-11-17 実測）。
        audit = parse_audit(open(sys.argv[3], encoding="utf-8", errors="replace").read().split("\n"))
    # 説明のつかない警報・監査との食い違いがあれば 3（人が見るべきものがある）。他は 0
    sys.exit(3 if report(alerts, logl, audit) else 0)
PYEOF
)

if [[ $self_test == 1 ]]; then
  exec python3 -c "$PY" --self-test
fi

LOG="${EDR_CHANGE_LOG:-/var/log/edr-changes.log}"
PG="${PG_CONTAINER:-kizashi-postgres}"
TENANT="${EDR_TENANT_ID:-00000000-0000-0000-0000-000000000001}"
U=$(docker exec "$PG" printenv POSTGRES_USER)
D=$(docker exec "$PG" printenv POSTGRES_DB)

status_cond="AND a.status = 'open'"
[[ $mode == all ]] && status_cond=""

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
# alerts は RLS（FORCE）なので tenant を名乗る。パスは警報ではなく元のイベントにある
# （古い警報は raw_event が空。2026-11-17 実測）。events は時刻で絞らないと全チャンクを見る。
docker exec "$PG" psql -U "$U" -d "$D" -At -F'|' -v ON_ERROR_STOP=1 -c "
SET app.tenant_id = '$TENANT';
SELECT a.id,
       to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'),
       a.status,
       coalesce(e.raw_data->>'process_name', ''),
       coalesce(e.raw_data->>'path', ''),
       coalesce(to_char(e.time AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS'), '')
FROM alerts a
LEFT JOIN LATERAL (
  SELECT raw_data, time FROM events
  WHERE event_id = a.event_ids[1]
    AND time BETWEEN a.created_at - interval '10 minutes' AND a.created_at + interval '1 minute'
  LIMIT 1) e ON true
WHERE a.title LIKE '%Distribution Directory Written Outside%'
  AND a.merged_into IS NULL
  AND a.created_at > now() - interval '$days days'
  $status_cond
ORDER BY a.created_at;" > "$tmp"
# SET の応答行を落とす。0 件のとき grep は 1 を返すので、pipefail で落ちないよう分けて書く
# （2026-11-17 実測: open が 0 件で何も出さずに終了コード 1 になった）。
sed -i '/^SET$/d' "$tmp"

# auditd の記録（key=edr_dist の書き込みと、監査の有効/無効の変化）。読むには root が
# 要る。読めなければ "-" を渡し、照合は「読めない」と出す（黙って飛ばさない）。
atmp=$(mktemp)
trap 'rm -f "$tmp" "$atmp"' EXIT
audit_arg=-
if sudo -n sh -c 'cat /var/log/audit/audit.log*' 2>/dev/null \
     | grep -E '^type=(SYSCALL|PATH|CWD|CONFIG_CHANGE|UNKNOWN\[1420\]) ' > "$atmp"; then
  audit_arg=$atmp
fi

echo "対象: $([[ $mode == all ]] && echo "全状態" || echo "open のみ")・直近 ${days} 日 / 記録: $LOG / 監査: $([[ $audit_arg == - ]] && echo "読めない" || echo "/var/log/audit/audit.log*")"
echo
python3 -c "$PY" "$tmp" "$LOG" "$audit_arg"
