#!/usr/bin/env bash
# 検証 EC2 の変更記録（追記専用）を書く・読む。検証 EC2 には
# /usr/local/bin/edr-change として置く（置き方は docs/ops/検証EC2の変更記録.md）。
#
#   edr-change init   --by <名前>                       記録を始める（sudo で 1 回だけ）
#   edr-change add    --by <名前> --target <対象> --change <前 → 後> [--undo <戻し方>] [--why <理由>]
#   edr-change env    --by <名前> --from <.env の控え> [--undo <戻し方>] [--why <理由>]
#   edr-change run    --by <名前> --service <svc[,svc]> [--why <理由>] -- <コマンド...>
#   edr-change dist   --by <名前> [--why <理由>]
#   edr-change read   [--hours <N>] [--grace-min <M>]   直近 N 時間（既定 24）。.env のタグを書き換えて M 分（既定 10）
#                                                     入れ替えの記録が続かなければ「書きかけ」と出す
#
# ## なぜ要るか
#
# 2026-09-29、検証 EC2 を 4 つの作業が同じ日に変え、互いの変更が見えていなかった
# （.env の SERVER_URL の書き換え、api の差し替え、#1349 の 127.0.0.1 化、
# 1.4.21 の署名）。後から分かったのは `.env.bak-*` の名前・コンテナの起動時刻・
# ファイルの mtime から推測したことだけだった。
#
# ## 形
#
# 1 行 1 件、タブ区切り。先頭は UTC の時刻、残りは key=value:
#
#   2026-09-30T01:02:03Z  by=<名前>  via=<ssh:IP|ssm|local>  target=<対象>  change=<前 → 後>  undo=<戻し方>  why=<理由>
#
# 既存の記録（deploy.log、.verify-in-progress）が人の読む 1 行なので、それに合わせた。
# 時刻が先頭なので `awk '$1 >= "…"'` でそのまま窓を切れる。
#
# ## 決まりごと
#
# - **`--by` は必須、空なら拒否する。** この箱のセッションは全員 ubuntu なので、
#   whoami では誰の作業か区別できない（署名の signed_by と同じ理由）
# - **秘匿値は書かない。** `env` は鍵の名前で秘匿を判定して長さだけ残し、
#   URL の userinfo は伏せる。`add` の本文には自分で秘匿値を書かないこと
# - **記録ファイルは chattr +a（追記のみ）。** `sed -i` も `>` も EPERM で落ちる。
#   書き換えたいときは訂正の行を足す
# - **記録を始めた時刻を先頭行に書く。** それより前は「変わっていない」ではなく
#   「記録が無い」。read は窓がそれより前に掛かると、その旨を出す
# - **書けなくても、包んだ作業は止めない**（run の終了コードは中のコマンドのもの）。
#   ただし書けなかったことは標準エラーに必ず出す
set -uo pipefail

LOG="${EDR_CHANGE_LOG:-/var/log/edr-changes.log}"
REPO="${EDR_CHANGE_REPO:-/home/ubuntu/edr-platform}"
DOWNLOADS="${EDR_CHANGE_DOWNLOADS:-/srv/downloads}"
MAXFIELD=600

die() { echo "edr-change: $*" >&2; exit 2; }

# ★**記録を 1 行書くあいだ、外部コマンドもサブシェルも起動しないこと。**
# 検証 EC2 には自分の EDR が入っていて、振る舞いルール「[BEHAVIORAL] 短時間の
# 大量プロセス生成（100 件 / 5 秒）」が、この道具を 1 回打っただけで鳴っていた
# （2026-12-16 07:16:26Z 実測。`edr-change add` と `verify-marker.sh release` の 1 秒に
# bash 32・awk 20・cat 10 …）。主因は via() で、親を 1 段たどるたびに
# `$(awk …)` と `$(cat …)`（サブシェル 2 つ＋外部 2 つ）を起動し、さらに 1 行ごとに
# `$(now)`・`$(clean …)`・`$(via)` のサブシェルを立てていた。`env` は鍵の数だけ
# これをくり返す。いまは時刻も親の辿りも項目の整形も bash の組み込みで済ませ、
# 結果は変数に返す（`printf -v`）。`$(…)` に戻すと、1 回ごとに fork が 1 つ増える。
# 試験は scripts/edr_change_test.py の「起動回数」の節。

# いまの UTC を変数 $1 に入れる（date を起動しない）。
now_into() {
  local TZ=UTC0
  printf -v "$1" '%(%Y-%m-%dT%H:%M:%SZ)T' -1
}
# 表示や awk に渡す口（呼ぶ側の 1 回きり。繰り返しの中では now_into を使う）。
now() { local t; now_into t; printf '%s' "$t"; }

# どこから来た操作か。SSH なら接続元 IP。SSM は環境変数が残らないので
# 親プロセスを辿って ssm-document-worker / ssm-session-worker を探す。
# 結果は VIA に入れ、1 回の実行で 1 回だけ辿る（env は鍵の数だけ emit する）。
VIA=""
via_resolve() {
  [[ -n "$VIA" ]] && return
  if [[ -n "${EDR_CHANGE_VIA:-}" ]]; then VIA="$EDR_CHANGE_VIA"; return; fi
  if [[ -n "${SSH_CLIENT:-}" ]]; then VIA="ssh:${SSH_CLIENT%% *}"; return; fi
  local pid=$$ ppid comm key val i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    ppid=""
    # /proc/<pid>/status の PPid: 行を組み込みの read で読む（awk を起動しない）。
    while read -r key val; do
      [[ "$key" == PPid: ]] && { ppid="$val"; break; }
    done 2>/dev/null < "/proc/$pid/status"
    pid="$ppid"
    [[ -z "$pid" || "$pid" -le 1 ]] && break
    comm=""
    read -r comm 2>/dev/null < "/proc/$pid/comm"
    case "$comm" in
      ssm-document-wo*|ssm-agent-work*) VIA="ssm"; return ;;
      ssm-session-wor*) VIA="ssm-session"; return ;;
      sshd*) VIA="ssh"; return ;;
    esac
  done
  VIA="local"
}

# 1 項目を 1 行に収めて変数 $1 に入れる: タブ・改行を空白に、長すぎれば切る。
clean_into() {
  local __s="${2//$'\t'/ }"
  __s="${__s//$'\r'/ }"; __s="${__s//$'\n'/ }"
  (( ${#__s} > MAXFIELD )) && __s="${__s:0:MAXFIELD}…"
  printf -v "$1" '%s' "$__s"
}

# 1 行を追記する。1 回の write で書く（PIPE_BUF 未満の O_APPEND は行が混ざらない）。
emit() {
  local by="$1" target="$2" change="$3" undo="$4" why="$5"
  local line T=$'\t' ts c_by c_target c_change c_undo c_why
  now_into ts; via_resolve
  clean_into c_by "$by"; clean_into c_target "$target"; clean_into c_change "$change"
  line="${ts}${T}by=${c_by}${T}via=${VIA}${T}target=${c_target}${T}change=${c_change}"
  [[ -n "$undo" ]] && { clean_into c_undo "$undo"; line+="${T}undo=${c_undo}"; }
  [[ -n "$why" ]] && { clean_into c_why "$why"; line+="${T}why=${c_why}"; }
  if [[ ! -e "$LOG" ]]; then
    echo "edr-change: 記録ファイル $LOG がありません（edr-change init が未実施）。この変更は記録されていません:" >&2
    echo "  $line" >&2
    return 1
  fi
  if ! printf '%s\n' "$line" >> "$LOG"; then
    echo "edr-change: $LOG に書けませんでした。この変更は記録されていません:" >&2
    echo "  $line" >&2
    return 1
  fi
  printf '%s\n' "$line"
}

# 秘匿とみなす鍵の名前。
is_secret_key() {
  [[ "${1^^}" =~ (PASS|SECRET|TOKEN|PRIVATE|CREDENTIAL|_KEY$|^KEY$|APIKEY|API_KEY|DSN|AUTH|COOKIE|SALT|WEBHOOK) ]]
}
show_value_into() { # var key value → 記録してよい表示を var に（サブシェルを立てない）
  local __k="$2" __v="$3"
  if [[ -z "$__v" ]]; then printf -v "$1" '(空)'; return; fi
  if is_secret_key "$__k"; then printf -v "$1" '***(%d文字)' "${#__v}"; return; fi
  # scheme://user:pass@host → scheme://***@host
  #
  # ★**credential 部は authority の「最後の `@`」まで。** `[^/@]+@` は `@` を
  # 含められないので最初の `@` で止まり、**パスワードの残りが記録に出る**。
  # 実測 (2026-11-06): `postgres://edr:P@ssw0rd@postgres:5432/edrplatform` が
  # `postgres://***@ssw0rd@postgres:5432/edrplatform` と書かれ、8 文字のうち
  # 6 文字が追記専用の記録に残った（消せない）。pgx v5.11 の区切り変更と
  # まったく同じ「最初か最後か」の誤り。
  #
  # `[^/]*@` は貪欲なので、最初の `/` より前にある最後の `@` で切れる。
  # パスの中の `@`（`http://u:p@h/path@tail`）は credential と見ない。
  if [[ "$__v" =~ ^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@([^/]*)(/.*)?$ ]]; then
    printf -v "$1" '%s***@%s%s' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"; return
  fi
  printf -v "$1" '%s' "$__v"
}

# .env を「鍵<TAB>値」に。コメントと空行は捨て、export 前置きと引用符は外す。
env_pairs() {
  sed -e 's/\r$//' "$1" | awk '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    { sub(/^[[:space:]]*export[[:space:]]+/, "") }
    index($0, "=") > 0 {
      k = substr($0, 1, index($0, "=") - 1); v = substr($0, index($0, "=") + 1)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", k)
      if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2)
      print k "\t" v
    }'
}

# 全コンテナ（停止中を含む。docker ps -a と同じ）を Docker Engine API から 1 行 1 つで読む。
#   engine_ps id    [<label フィルタ>]   短縮 ID（docker ps の {{.ID}} と同じ 12 桁）
#   engine_ps names [<label フィルタ>]   名前（docker ps の {{.Names}} と同じ選び方）
# 並びは Engine API の返す順（作成の新しい順）で、docker ps はこれをそのまま出す。
#
# ★**`docker ps` を起動しないこと。** 検証 EC2 には自分の EDR が入っていて、Sigma
# 「Container and Orchestration Discovery」（CommandLine|contains: docker ps）が
# この道具で記録するたびに鳴っていた（2026-12-15 15:58:21Z に `docker ps -a
# --format {{.Names}}` 由来の 1 件を実測）。ルールは緩めず、発生源で起動しない。
# ★`curl --unix-socket …docker.sock` にもしないこと。コマンドラインに docker.sock が
# 載り、コンテナ脱出のルール（high）に当たる。ソケットのパスは python の中でだけ扱う。
# 前例は scripts/bind-mount-drift.sh の running_containers()（#2497）。
engine_ps() {
  python3 - "$@" <<'PY'
import http.client, json, os, socket, sys, urllib.parse

field = sys.argv[1]
label = sys.argv[2] if len(sys.argv) > 2 else ""
host = os.environ.get("DOCKER_HOST") or "unix:///var/run/docker.sock"
if not host.startswith("unix://"):
    print("DOCKER_HOST が unix:// ではありません: " + host, file=sys.stderr)
    sys.exit(2)
path = host[len("unix://"):]

class UnixHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(path)

q = {"all": "1"}
if label:
    q["filters"] = json.dumps({"label": [label]})
conn = UnixHTTPConnection("docker", timeout=30)
try:
    conn.request("GET", "/containers/json?" + urllib.parse.urlencode(q))
    resp = conn.getresponse()
    body = resp.read()
except OSError as e:
    print("Docker Engine API に繋がりません: %s" % e, file=sys.stderr)
    sys.exit(2)
if resp.status != 200:
    print("Docker Engine API が %d を返しました" % resp.status, file=sys.stderr)
    sys.exit(2)
for c in json.loads(body):
    if field == "id":
        v = (c.get("Id") or "")[:12]
    else:
        # docker ps の {{.Names}}: 先頭の / を落とし、--link の別名（/a/b）は飛ばす。
        # 別名しか無ければ全部を , で繋ぐ（docker CLI と同じ）。
        names = [n[1:] if n.startswith("/") else n for n in (c.get("Names") or [])]
        plain = [n for n in names if "/" not in n]
        v = ",".join(plain if plain else names)
    if v:
        print(v)
PY
}

# compose のサービス名から、今のコンテナのイメージ・イメージ ID・起動時刻を 1 語で。
svc_state() {
  local svc="$1" ids out="" id
  # 読めなかったものを「(コンテナ無し)」と書かない（前は docker ps の失敗も無しに見えた）。
  ids="$(engine_ps id "com.docker.compose.service=${svc}" 2>/dev/null)" \
    || { printf '(コンテナの一覧を読めません)'; return; }
  [[ -z "$ids" ]] && { printf '(コンテナ無し)'; return; }
  # コンテナの数によらず docker inspect は 1 回（1 つずつ起動しない）。出力は渡した順に 1 行ずつ。
  # shellcheck disable=SC2086 # ids は 12 桁の ID を改行で並べたもの
  out="$(docker inspect --format '{{.Config.Image}}@{{slice .Image 7 19}} {{.State.Status}} 起動{{.State.StartedAt}}' $ids 2>/dev/null | sed -E 's/\.[0-9]+Z/Z/')"
  printf '%s' "${out//$'\n'/ }"
}

# 共通の引数。
BY="" TARGET="" CHANGE="" UNDO="" WHY="" FROM="" SERVICES="" HOURS=24 GRACE_MIN=10
parse() {
  while (( $# )); do
    case "$1" in
      --by) BY="${2-}"; shift 2 ;;
      --target) TARGET="${2-}"; shift 2 ;;
      --change) CHANGE="${2-}"; shift 2 ;;
      --undo) UNDO="${2-}"; shift 2 ;;
      --why) WHY="${2-}"; shift 2 ;;
      --from) FROM="${2-}"; shift 2 ;;
      --service) SERVICES="${2-}"; shift 2 ;;
      --hours) HOURS="${2-}"; shift 2 ;;
      --grace-min) GRACE_MIN="${2-}"; shift 2 ;;
      --) shift; REST=("$@"); return ;;
      *) die "知らない引数: $1" ;;
    esac
  done
}
need_by() {
  [[ -n "${BY// /}" ]] || die "--by <名前> が要ります（セッション名・PR 番号など。この箱では全員 ubuntu なので whoami では区別できません）"
}

# 記録どうしの突き合わせ: .env のサービス別タグ（env:*_IMAGE_TAG）を書き換えた行に、
# そのタグで動き出したコンテナの行（svc:<サービス> の「→ 後」に `:<新しいタグ>@`）が
# 続いているか。続いていなければ、タグだけ変えてコンテナは古いまま —— 「書きかけ」。
#
# 2026-11-18、`*_IMAGE_TAG` だけが書き換わり、コンテナは入れ替わらないまま 18 分
# 放置された。記録には env: の行があって svc: の行が無い形で見えていたが、read は
# 並べるだけで、気づくのは読む人次第だった。
#
# サービス名ではなく**新しいタグ**で突き合わせる。11-17 の #1968 は env を 4 つ
# 書き換えたあと `svc:ingest`・`svc:detect`（compose のサービス名は ingestion・detection）で
# 記録し、どちらも「(コンテナ無し) → (コンテナ無し)（変化なし）」だった。名前だけ見ると
# 入れ替えたように読めるが、その記録は ingestion と detection を動かしていない。
#
# 素の IMAGE_TAG は突き合わせない（サービス別のタグがあればそちらが勝つので、
# どのサービスが動くべきかが記録からは決まらない）。
pending_tags() {
  local since="$1"
  echo "== 記録どうしの突き合わせ（.env のタグ → コンテナの入れ替え。猶予 ${GRACE_MIN} 分）"
  awk -F'\t' -v s="$since" -v now="$(now)" -v grace="$GRACE_MIN" '
    # 2026-11-18T01:02:03Z → 秒。暦の計算だけで出す（Ubuntu の mawk には mktime が無いことがある）。
    function ep(t,   y, m, d, a) {
      y = substr(t, 1, 4) + 0; m = substr(t, 6, 2) + 0; d = substr(t, 9, 2) + 0
      if (m <= 2) { y--; m += 12 }
      a = int(365.25 * (y + 4716)) + int(30.6001 * (m + 1)) + d - 2440588 + 2 - int(y / 100) + int(int(y / 100) / 4)
      return (a - 1) * 86400 + substr(t, 12, 2) * 3600 + substr(t, 15, 2) * 60 + substr(t, 18, 2)
    }
    # svc: の「→ 後」が、このタグのイメージか。タグの直後は @（イメージ ID）・空白・行末のどれか
    # （updater の手書きの行は `edr-platform-updater:local-185e2bcc rev=…` の形）。
    function hastag(a, t,   p, c) {
      while ((p = index(a, ":" t)) > 0) {
        c = substr(a, p + length(t) + 1, 1)
        if (c == "@" || c == " " || c == "") return 1
        a = substr(a, p + 1)
      }
      return 0
    }
    function field(k,   i) { for (i = 2; i <= NF; i++) if (index($i, k "=") == 1) return substr($i, length(k) + 2); return "" }
    BEGIN {
      svc["API"] = "api"; svc["DETECT"] = "detection"; svc["INGEST"] = "ingestion"
      svc["FRONTEND"] = "frontend"; svc["UPDATER"] = "updater"
      nowe = ep(now); n = 0
    }
    {
      tg = field("target"); ch = field("change")
      if (tg ~ /^env:[A-Z]+_IMAGE_TAG$/) {
        k = substr(tg, 5); sub(/_IMAGE_TAG$/, "", k)
        if (!(k in svc)) next
        p = index(ch, " → "); if (!p) next
        tag = substr(ch, p + length(" → ")); sub(/[ （].*$/, "", tag)
        # 鍵を消したら、待っていた書き換えは取り消し（compose は素の IMAGE_TAG に戻るので、
        # 消したタグを入れる必要はもう無い）。
        if (tag == "(削除)") { if (k in open) { st[open[k]] = "superseded"; delete open[k] }; next }
        if (tag == "") next
        # 入れ替えを待っているうちに同じ鍵がまた書き換わったら、前の分は置き換えられた。
        # 待ちの始まりは最初の書き換えのまま引き継ぐ（11-18 の #1988 は 12:54 に書き換え、
        # 13:02 に書き直し、13:12 に入れ替えた。書き直しから測ると 10 分、実際は 18 分）。
        s0 = $1
        if (k in open) { s0 = S0[open[k]]; st[open[k]] = "superseded"; delete open[k] } else NC[k] = 0
        n++; T[n] = $1; S0[n] = s0; K[n] = k; TAG[n] = tag; BY[n] = field("by"); st[n] = "open"; open[k] = n
        CH[k, ++NC[k]] = n            # 入れ替えを待つあいだの書き換えの列
        next
      }
      if (tg ~ /^svc:/) {
        sv = substr(tg, 5)
        p = index(ch, " → "); after = p ? substr(ch, p + length(" → ")) : ""; before = p ? substr(ch, 1, p - 1) : ""
        for (k in open) {
          i = open[k]
          if (svc[k] != sv) continue
          # 置き換えられた途中のタグが「前」にあれば、それは記録の無いところで動き出していた。
          # 待ちの始まりを、その次の書き換えへ付け替える。
          for (j = NC[k] - 1; j >= 1; j--) {
            c = CH[k, j]
            if (!(c in NOREC) && hastag(before, TAG[c])) {
              q = index(before, "起動")
              NOREC[c] = $1; DT[c] = q ? substr(before, q + length("起動"), 20) : $1
              S0[i] = T[CH[k, j + 1]]
              break
            }
          }
          # 「前」がもうこのタグなら、入れ替えは記録の無いところで済んでいた。起動時刻で測る。
          # 11-17 の #1972 は ingestion・detection を svc:ingest・svc:detect の名前で記録し、
          # 実際の入れ替わり（17:21）は 18:46 の行の「前」にしか残っていなかった。
          if (hastag(before, TAG[i])) {
            q = index(before, "起動")
            st[i] = "done"; NOREC[i] = $1; DT[i] = q ? substr(before, q + length("起動"), 20) : $1
            delete open[k]
            continue
          }
          # 「前」が違い「→ 後」がこのタグなら、この行が入れ替えた。「前」を先に見るのは、
          # 記録の無い入れ替えの後に build などを包んだ「変化なし」の行が来ると、前も後も
          # このタグになり、後だけ見るとその行の時刻で入れ替えたことになるから。
          if (hastag(after, TAG[i])) { st[i] = "done"; DT[i] = $1; delete open[k] }
        }
      }
    }
    END {
      shown = 0; bad = 0
      for (i = 1; i <= n; i++) {
        if (T[i] < s) continue
        if (st[i] == "superseded" && !(i in NOREC)) continue
        el = int((nowe - ep(S0[i])) / 60)
        line = T[i] "  " K[i] "_IMAGE_TAG=" TAG[i] "  (by=" BY[i] ")"
        if (S0[i] != T[i]) line = line "  ※最初の書き換えは " S0[i]
        if (i in NOREC) {
          lag = int((ep(DT[i]) - ep(T[i])) / 60)
          line = T[i] "  " K[i] "_IMAGE_TAG=" TAG[i] "  (by=" BY[i] ")"
          print "  入れ替えの記録が無い: " line " → " NOREC[i] " の svc:" svc[K[i]] " の「前」がこのタグ（起動 " DT[i] "、書き換えから " lag " 分）"
          shown++; continue
        }
        if (st[i] == "done") {
          lag = int((ep(DT[i]) - ep(S0[i])) / 60)
          if (lag >= grace) { print "  遅れて入れ替え（" lag " 分後 " DT[i] "）: " line; shown++ }
          continue
        }
        if (el < grace) print "  入れ替え待ち（経過 " el " 分）: " line
        else { print "  ★書きかけ: " line " → svc:" svc[K[i]] " がこのタグで動き出した記録がありません（経過 " el " 分）"; bad++ }
        shown++
      }
      if (!shown) print "  （食い違いなし。窓の中のサービス別タグの書き換えには、どれも入れ替えの記録が続いています）"
      if (bad) print "  → タグだけ変わり、コンテナは古いままかもしれません。docker inspect でそのサービスのイメージを確かめ、入れ替えたなら svc: の行を足すこと"
    }' "$LOG"
}

cmd="${1-}"; shift || true
REST=()
case "$cmd" in
  init)
    parse "$@"; need_by
    if [[ -e "$LOG" ]]; then
      echo "既にあります: $LOG（先頭行）"; head -n 1 "$LOG"
      lsattr "$LOG" 2>/dev/null
      exit 0
    fi
    [[ $EUID -eq 0 ]] || die "init は sudo で実行してください（$LOG を作り chattr +a を付けます）"
    install -m 0664 -o root -g "${EDR_CHANGE_GROUP:-ubuntu}" /dev/null "$LOG" || die "$LOG を作れません"
    emit "$BY" "log:$LOG" "記録を開始" "" \
      "これより前の変更はここに無い。無いことは「変わっていない」ではない（.env.bak-* の名前・コンテナの起動時刻・mtime で推測するしかない）" \
      >/dev/null || exit 1
    if chattr +a "$LOG" 2>/dev/null; then
      echo "作りました: $LOG（chattr +a: 追記のみ）"
    else
      echo "作りました: $LOG — ★chattr +a を付けられませんでした（書き換えを防げません）" >&2
    fi
    lsattr "$LOG" 2>/dev/null; head -n 1 "$LOG"
    ;;

  add)
    parse "$@"; need_by
    [[ -n "$TARGET" && -n "$CHANGE" ]] || die "--target と --change が要ります"
    emit "$BY" "$TARGET" "$CHANGE" "$UNDO" "$WHY"
    ;;

  env)
    # 控え（.env.bak-*）と今の .env を鍵ごとに比べ、変わった鍵を 1 行ずつ書く。
    # この箱の慣習（cp .env .env.bak-<印> → 編集）にそのまま乗る。
    parse "$@"; need_by
    [[ -n "$FROM" ]] || die "--from <編集前の控え> が要ります（例: --from .env.bak-20260930-serverurl）"
    cur="${EDR_CHANGE_ENV:-$REPO/.env}"
    [[ "$FROM" == /* ]] || FROM="$REPO/$FROM"
    [[ -f "$FROM" ]] || die "控えがありません: $FROM"
    [[ -f "$cur" ]] || die ".env がありません: $cur"
    declare -A old=() new=()
    while IFS=$'\t' read -r k v; do old["$k"]="$v"; done < <(env_pairs "$FROM")
    while IFS=$'\t' read -r k v; do new["$k"]="$v"; done < <(env_pairs "$cur")
    n=0 rc=0
    for k in $(printf '%s\n' "${!old[@]}" "${!new[@]}" | sort -u); do
      o_set=0 n_set=0
      [[ -v "old[$k]" ]] && o_set=1
      [[ -v "new[$k]" ]] && n_set=1
      if (( o_set && n_set )) && [[ "${old[$k]}" == "${new[$k]}" ]]; then continue; fi
      if (( o_set )); then show_value_into before "$k" "${old[$k]}"; else before="(無し)"; fi
      if (( n_set )); then show_value_into after "$k" "${new[$k]}"; else after="(削除)"; fi
      if [[ "$before" == "$after" ]]; then after="$after（値は変更、伏せ字）"; fi
      undo="$UNDO"
      if [[ -z "$undo" ]]; then
        if (( ! o_set )); then undo="$k の行を消す"
        elif is_secret_key "$k"; then undo="$k を ${FROM##*/} の値に戻す"
        else show_value_into ov "$k" "${old[$k]}"; undo="$k=${ov} に戻す（控え ${FROM##*/}）"
        fi
      fi
      emit "$BY" "env:$k" "$before → $after" "$undo" "$WHY" || rc=1
      n=$((n + 1))
    done
    (( n == 0 )) && echo "edr-change: ${FROM##*/} と .env に差がありません（何も書いていません）" >&2
    exit $rc
    ;;

  run)
    # コマンドを包み、前後で各サービスのコンテナ（イメージ・起動時刻）を記録する。
    # 例: edr-change run --by S --service api -- docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --no-deps api
    parse "$@"; need_by
    [[ -n "$SERVICES" ]] || die "--service <compose のサービス名[,…]> が要ります"
    (( ${#REST[@]} )) || die "-- の後にコマンドが要ります"
    IFS=',' read -r -a svcs <<< "$SERVICES"
    declare -A before=()
    for s in "${svcs[@]}"; do before["$s"]="$(svc_state "$s")"; done
    "${REST[@]}"; crc=$?
    for s in "${svcs[@]}"; do
      after="$(svc_state "$s")"
      res=""; (( crc != 0 )) && res="（コマンドは exit $crc）"
      [[ "${before[$s]}" == "$after" ]] && res+="（変化なし）"
      emit "$BY" "svc:$s" "${before[$s]} → ${after}${res}" \
        "${UNDO:-前のイメージ ${before[$s]%% *} に <SVC>_IMAGE_TAG を戻して up -d --no-deps $s}" \
        "${WHY:+$WHY / }cmd: ${REST[*]}" >/dev/null || true
    done
    exit $crc
    ;;

  dist)
    # 配布ディレクトリの今の状態（版・署名者・一覧と署名の指紋）を記録する。
    # 前の状態は、この記録の直前の dist 行。置き換える**前にも**一度呼ぶと前後が揃う。
    parse "$@"; need_by
    rj="$DOWNLOADS/release.json"
    [[ -f "$rj" ]] || die "$rj がありません"
    ver="$(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "$rj" | head -n1 | sed -E 's/.*"([^"]*)"$/\1/')"
    sby="$(grep -o '"signed_by"[[:space:]]*:[[:space:]]*"[^"]*"' "$rj" | head -n1 | sed -E 's/.*"([^"]*)"$/\1/')"
    rsha="$(sha256sum "$rj" | cut -c1-12)"
    if [[ -f "$rj.sig" ]]; then ssha="$(sha256sum "$rj.sig" | cut -c1-12)"; else ssha="(署名無し)"; fi
    # 配布物は dist 以外の target でも記録される（.staged から入れ替えた回は
    # target=file:$DOWNLOADS/.staged/…、1.4.26 は svc:api と svc:downloads）。
    # 前回値を dist 行だけから取ると、その間の版を飛ばした「前 → 後」になり、
    # dist 行が 1 つも無ければ、記録があるのに「(記録無し)」と書く（2026-10-15、
    # 1.4.26 で実際に起きた）。直前の dist 行より後にある、配布に触れた記録を数えて
    # 前回値に添える。dist 行の中身は自由記述なので、版を推し量って繋ぎはしない。
    prev="$(awk -F'\t' -v d="$DOWNLOADS" '
      $4 == "target=dist:" d { l = $5; n = 0; last = ""; next }
      # 見るのは target だけ。change の本文には「/srv/downloads は不変」のような
      # 触れていない記録も出てくる。
      $4 ~ /^target=svc:downloads/ || index($4, d) {
        n++; last = $1 " " $4
      }
      END {
        sub(/^change=/, "", l); sub(/.*→ /, "", l)
        if (l != "" && n > 0)  printf "%s（その後 dist 以外の記録 %d 件、最後 %s）", l, n, last
        else if (l != "")      print l
        else if (n > 0)        printf "(dist の行は無し。配布に触れた記録 %d 件、最後 %s)", n, last
      }' "$LOG" 2>/dev/null)"
    emit "$BY" "dist:$DOWNLOADS" "${prev:-(記録無し)} → version=${ver:-?} signed_by=${sby:-(無し)} release.json=${rsha} sig=${ssha}" \
      "$UNDO" "$WHY"
    ;;

  read)
    parse "$@"
    [[ "$HOURS" =~ ^[0-9]+$ ]] || die "--hours は整数"
    [[ "$GRACE_MIN" =~ ^[0-9]+$ ]] || die "--grace-min は整数"
    since="$(date -u -d "$HOURS hours ago" +%Y-%m-%dT%H:%M:%SZ)"
    # ★**出す順番は「要約 → 記録の本体 → 終端の行」。** 読む口（ssm-run.sh）は SSM の
    # 標準出力を **先頭 24,000 バイトまで**しか受け取れない。以前は記録の本体を先に
    # 出していたので、変更の多い窓では本体の途中で切れ、その後ろの「突き合わせ」と
    # 「痕跡」がまるごと消えた —— 切れたことを示すものも無く、全部読めたように見えた
    # （2026-11-18 実測。read 30 が 04:58:41Z の行で切れた）。だから長さの決まらない
    # 本体を最後に回し、最後の行に `== 終わり` を出す。手元の口
    # （scripts/ec2-change-log.sh）はこの行が無ければ「途中で切れた」と断る。
    echo "== 検証 EC2 の変更記録: $since 以降（直近 ${HOURS} 時間）  いま $(now)"
    nrec="-"
    if [[ ! -e "$LOG" ]]; then
      echo "★記録ファイル $LOG がありません。**変更が無かったのではなく、記録していません。**"
    else
      first="$(head -n 1 "$LOG")"
      start="${first%%$'\t'*}"
      echo "記録開始: $start  ($(lsattr "$LOG" 2>/dev/null | cut -c1-22 | tr -d ' '))"
      if [[ "$since" < "$start" ]]; then
        echo "★窓の先頭 $since は記録開始より前です。$since 〜 $start の変更は記録に無く、**不明**です。"
      fi
      nrec="$(awk -F'\t' -v s="$since" '$1 >= s' "$LOG" | wc -l | tr -d ' ')"
      echo "この窓の記録: ${nrec} 行（本体は痕跡の後ろ、最後に出します）"
      echo
      pending_tags "$since"
    fi
    # 記録に無い変更を見落とさないよう、同じ窓で観測できる痕跡を並べる。
    # 記録の行と突き合わせるのは読む人の仕事（1 対 1 にならないので自動で消し込まない）。
    echo
    echo "== 同じ窓の痕跡（記録が無ければ、誰かが書き忘れた変更）"
    echo "-- 起動したコンテナ"
    if names="$(engine_ps names 2>&1)"; then
      # コンテナの数によらず docker inspect は 1 回（以前は 1 つずつ起動していた）。
      cs=()
      while read -r c; do [[ -n "$c" ]] && cs+=("$c"); done <<<"$names"
      if (( ${#cs[@]} )); then
        docker inspect --format '{{.State.StartedAt}} {{.Name}} {{.Config.Image}}' "${cs[@]}" 2>/dev/null \
          | sed -E 's/\.[0-9]+Z/Z/; s# /# #' | awk -v s="$since" '$1 >= s' | sort
      fi
    else
      # 読めなかったのを「起動したコンテナは無い」に見せない。
      echo "★コンテナの一覧を読めません（${names}）。起動したコンテナは**不明**です。"
    fi
    echo "-- 書き換わったファイル（$REPO の .env*・compose、$DOWNLOADS）"
    # 時刻は find が UTC で書く（以前は 1 ファイルごとに date を起動していた）。
    # 秒の端数は切り捨て（date -d @<整数部> と同じ）。
    fmt='%T@ %TY-%Tm-%TdT%TH:%TM:%TS %p\n'
    { TZ=UTC0 find "$REPO" -maxdepth 1 \( -name '.env*' -o -name 'docker-compose*' -o -name '.verify-in-progress' \) \
           -newermt "$since" -printf "$fmt" 2>/dev/null
      TZ=UTC0 find "$DOWNLOADS" -maxdepth 1 -type f -newermt "$since" -printf "$fmt" 2>/dev/null
    } | sort -n | tail -n 40 | sed -E 's/^[^ ]+ ([^ .]+)(\.[0-9]*)? /\1Z /'
    if [[ -f "$REPO/.verify-in-progress" ]]; then
      echo "-- 実機確認の印: $(cat "$REPO/.verify-in-progress")"
    fi
    if [[ -e "$LOG" ]]; then
      echo
      echo "== 記録の本体（${nrec} 行）"
      awk -F'\t' -v s="$since" '$1 >= s' "$LOG" | sed 's/\t/  /g'
      [[ "$nrec" == 0 ]] && echo "（この窓の記録は 0 行）"
    fi
    echo
    echo "== 終わり（記録 ${nrec} 行）"
    ;;

  ""|-h|--help|help)
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
    ;;
  *)
    die "知らないサブコマンド: $cmd（init/add/env/run/dist/read）"
    ;;
esac
