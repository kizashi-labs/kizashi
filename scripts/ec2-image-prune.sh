#!/usr/bin/env bash
# 検証 EC2 で、使われていない古い edr-platform のイメージ（server-* と frontend）を決まった基準で片付ける。
#
#   SSM_COMMENT="<名乗り> イメージの棚卸し" scripts/verify-ec2.sh --script scripts/ec2-image-prune.sh list
#   SSM_COMMENT="<名乗り> イメージの片付け" scripts/verify-ec2.sh --script scripts/ec2-image-prune.sh apply <名乗り>
#
# **既定は list（消さない）。** apply は、list と同じ基準で選んだものだけを消し、
# 消したタグの一覧を ~/image-prune-<時刻>.list に残して edr-change に 1 行書く。
#
# 残すもの（どれか 1 つに当たれば残す）:
#   1. どこかのコンテナ（止まっているものも）が使っている
#   2. ~/edr-platform/.env の *_IMAGE_TAG・共有の IMAGE_TAG が指している
#   3. リポジトリ（api / ingest / detect / frontend …）ごとに新しい方から KEEP 世代（既定 3）
#   4. 作られてから MIN_AGE_DAYS 日（既定 3）以内
# 対象は `REPO_PREFIXES` のどれかで始まるリポジトリだけ（既定は
# `ghcr.io/kizashi-labs/kizashi-` と、ローカル名の `edr-platform-`）。
# それ以外のイメージには触らない。
#
# ★**ローカル名を入れたのは、updater が 1 本も対象になっていなかったから
# （2026-12-09 に判明）。** 接頭辞が ghcr の 1 つきりだったので、compose が
# ローカル名で焼く `edr-platform-updater` は**基準の外**にあり、11-09 から
# **94 タグ**溜まっていた（使っていない 93 本で推定 3.8GB。1 本あたりの増分は
# 実測 41MB ＝ バイナリ層 33.7MB ＋ 7.37MB、土台 261MB は共有）。
#
# ★**この穴は、道具の出力からは見えなかった。** `list` は「残す: 75 タグ」と
# 言っていて、その 75 は対象 4 リポジトリ（20+19+18+18）の合計 —— **94 本は
# 数にも入っていない**。「残す」と「消す候補」しか出さないので、**対象外の
# ものは 0 と区別が付かない**。だから接頭辞を足すのと同時に、
# **対象外の edr-platform 系を数える指標**（`kizashi_image_prune_untracked_tags`）
# を足して、次に同じ形の穴が開いたら鳴るようにした（`EDRImagePruneUntracked`）。
#
# なぜ要るか: 焼くたびに 350MB 前後のイメージが残り、2026-11-05 には 9 月のものだけで
# 78 タグ・24GB が溜まっていた（手で片付けた）。以前はディスクが埋まって SSH ごと
# 失ったことがある（docs/ops の検証 EC2 の事故の記録）。
#
# ★**手で打つ間隔では追いつかない**ので、deploy/image-prune/ の systemd タイマーが
# 1 日 1 回これを apply で起こす。手で打った実績:
#
#	2026-11-05   78 タグ / 24GB   （9 月分だけが溜まっていた）
#	2026-11-25   63 タグ /  9GB
#	2026-12-02  133 タグ / 18GB   ← 1.4.48〜1.4.52 を続けて配った週
#
# **20 日・7 日の間隔で人が気づいて打っていた。** 最後の回はディスクが 74% で
# DiskSpaceLow が鳴っていて、片付けたら 65% に落ちた。
#
# ★**指標を出すのはタイマー化のため。** ログファイルは誰も読まない（ビルドキャッシュ
# 側の ~/docker-prune.log がそうだった）。止まっていたら警報が鳴るように、走った
# 時刻と結果を node-exporter の textfile に書く。警報は edr-infra-alerts.yml の
# edr_image_prune。**見送り（印があった）と「走っていない」は別の値にする** ——
# 同じ 0 にすると、どちらなのか読む側から分からない。
#
# ★**残す基準 1〜4 は OR である。** だから **`KEEP` を下げても、ほとんど何も増えない**
# —— 毎日焼いている箱では「新しい KEEP 世代」は日数の側にも当たるので、効く摘みは
# `MIN_AGE_DAYS` だけになる。実測 (2026-12-08、検証 EC2):
#
#	KEEP/MIN_AGE   残す    消す候補   解放（UNIQUE SIZE の合計 ＝ 下限）
#	3 / 7 日       160       7        1.09 GB
#	3 / 5 日       111      56        8.45 GB
#	3 / 3 日        71      96       14.52 GB
#	2 / 3 日        71      96       同じ（KEEP を下げても 1 件も増えない）
#	1 / 3 日        71      96       同じ
#
# ★**戻せる床は `KEEP` が作っている。日数ではない。** 新しい KEEP 世代は日数に
# 関係なく残るので、`MIN_AGE_DAYS` を縮めても「各リポジトリの新しい 3 世代」は
# 常に手元にある。日数の窓は「今週焼いたものは全部置いておく」という**上積み**で、
# 縮めて失うのは 4 世代目より古いものだけ（必要なら SHA から焼き直す）。
#
# ★**既定を 7 → 3 にした理由（2026-12-08）。** この箱は 5 サービスを毎日焼くので、
# 7 日の窓では 160 タグ・57.83 GB が常駐し、**日次タイマーが追いついていても
# ディスクが 75.4% で張り付いて `DiskSpaceLow`（> 70%）が 12-04 から鳴り続けていた**。
# 3 日にして 96 タグ・13.2 GB を解放し、75.4% → 69.1% に落ちた。
# ★**余裕は 0.9 ポイント（約 1.8 GB）しかない。** イメージ側はこれで頭打ちで
# （`Images` の Reclaimable が上限）、次に空けるならビルドキャッシュの上限
# （`MAX_USED_SPACE`。12-08 に 20GB → 12GB にして 11.23 GB 回収）か参照 0 の
# ボリュームを見ること（12-08 に旧構成の 12 個で 0.9 GB 回収）。
set -euo pipefail
MODE="${1:-list}"; BY="${2:-}"
KEEP="${KEEP:-3}"; MIN_AGE_DAYS="${MIN_AGE_DAYS:-3}"
# 空白区切り。**ローカル名の接頭辞を落とさないこと**（updater がここだけで決まる）。
REPO_PREFIXES="${REPO_PREFIXES:-ghcr.io/kizashi-labs/kizashi- edr-platform-}"
# 対象外でも「うちのもの」と分かる綴り。これに当たるのに接頭辞に当たらないものを数える。
UNTRACKED_MARK="${UNTRACKED_MARK:-edr-platform}"
# タイマーからは drop-in の Environment で渡る。手で打つときは既定の ~/edr-platform。
EDR_REPO="${EDR_REPO:-$HOME/edr-platform}"
OUT="${EDR_IMAGE_PRUNE_OUT:-}"

# ★**集計変数は既存の `keep` をそのまま使う。** ここで `kept` のような別名を
# 作って write_metrics から読むと、**指標名は正しいのに値だけが嘘になる** ——
# 2026-12-02 の投入でそれを踏んだ（list は「残す: 71 タグ」と出しているのに
# `kept_tags 0` を書いていた）。`EXPORTERS` の接頭辞検査も名前ごとの突き合わせも
# 「名前が在るか」しか見ないので、**この種の取り違えは検査を素通りする**。
candidates=0 keep=0 removed=0 ran=0 skipped=0 untracked=0
# 指標は**どの出口でも書く**。書かない出口が 1 つあると、そこを通ったときだけ
# 系列が古いままになり、「止まっている」と見分けが付かない。
write_metrics() {
  [ -n "$OUT" ] || return 0
  local tmp="$OUT.tmp.$$"
  {
    echo "# HELP kizashi_image_prune_candidates Tags that match the removal criteria right now."
    echo "# TYPE kizashi_image_prune_candidates gauge"
    echo "kizashi_image_prune_candidates $candidates"
    echo "# HELP kizashi_image_prune_kept_tags Tags kept by the criteria (in use, .env, newest generations, recent)."
    echo "# TYPE kizashi_image_prune_kept_tags gauge"
    echo "kizashi_image_prune_kept_tags $keep"
    echo "# HELP kizashi_image_prune_removed_tags Tags removed by the last apply (0 in list mode)."
    echo "# TYPE kizashi_image_prune_removed_tags gauge"
    echo "kizashi_image_prune_removed_tags $removed"
    echo "# HELP kizashi_image_prune_ran 1 if the last attempt actually removed something."
    echo "# TYPE kizashi_image_prune_ran gauge"
    echo "kizashi_image_prune_ran $ran"
    echo "# HELP kizashi_image_prune_untracked_tags edr-platform tags that no REPO_PREFIXES entry covers (a hole in the criteria)."
    echo "# TYPE kizashi_image_prune_untracked_tags gauge"
    echo "kizashi_image_prune_untracked_tags $untracked"
    echo "# HELP kizashi_image_prune_skipped 1 if apply stood down because a verification marker was held."
    echo "# TYPE kizashi_image_prune_skipped gauge"
    echo "kizashi_image_prune_skipped $skipped"
    echo "# HELP kizashi_image_prune_last_run_timestamp_seconds Unix time this tool last ran (including a skipped run)."
    echo "# TYPE kizashi_image_prune_last_run_timestamp_seconds gauge"
    echo "kizashi_image_prune_last_run_timestamp_seconds $(date +%s)"
  } > "$tmp"
  mv -f "$tmp" "$OUT"
}

# コンテナとイメージの一覧を Docker Engine API から読む。出す行は前に起動していた
# docker CLI と同じ形にしてある:
#   engine_list containers   参照<TAB>イメージ ID 12 桁
#                            （docker ps -a --format {{.Image}} と、各コンテナの
#                             docker inspect {{.Image}} を sha256: 抜きで 12 桁にしたもの）
#   engine_list images       repo<TAB>tag<TAB>ID 12 桁<TAB>作成（UTC）<TAB>大きさ
#                            （docker images --format '{{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.CreatedAt}}\t{{.Size}}'）
#
# ★**`docker ps` / `docker images` を起動しないこと。** 検証 EC2 には自分の EDR が入って
# いて、Sigma「Container and Orchestration Discovery」（CommandLine|contains:
# docker ps / docker images）が、この日次タイマーのたびに鳴っていた（2026-12-09〜15 に
# 毎日 3 件。祖先が /bin/bash だけの、SSM を経ない行）。ルールは緩めず、発生源で起動しない。
# ★`curl --unix-socket …docker.sock` にもしないこと。コマンドラインに docker.sock が
# 載り、コンテナ脱出のルール（high）に当たる。ソケットのパスは python の中でだけ扱う。
# 前例は scripts/bind-mount-drift.sh の running_containers()（#2497）と edr-change（#2501）。
engine_list() {
  python3 - "$1" <<'PY'
import datetime, http.client, json, math, os, socket, sys

what = sys.argv[1]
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

def get(url):
    conn = UnixHTTPConnection("docker", timeout=60)
    try:
        conn.request("GET", url)
        resp = conn.getresponse()
        body = resp.read()
    except OSError as e:
        print("Docker Engine API に繋がりません: %s" % e, file=sys.stderr)
        sys.exit(2)
    if resp.status != 200:
        print("Docker Engine API が %d を返しました（%s）" % (resp.status, url), file=sys.stderr)
        sys.exit(2)
    return json.loads(body)

def short(i):
    # stringid.TruncateID と同じ: 「sha256:」などの前置きを落として 12 桁
    return (i or "").split(":", 1)[-1][:12]

def familiar(ref):
    # docker CLI の {{.Image}} と同じ見え方: 既定のレジストリ・library/ を落とし、
    # ダイジェスト（@sha256:…）は外す（--no-trunc でないとき）
    if "@" in ref:
        ref = ref.split("@", 1)[0]
    for p in ("docker.io/library/", "index.docker.io/library/", "docker.io/", "index.docker.io/"):
        if ref.startswith(p):
            return ref[len(p):]
    return ref

def human(n):
    # go-units の HumanSizeWithPrecision(n, 3)（docker images の SIZE と同じ 10 進）
    units = ["B", "kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"]
    n = float(n); i = 0
    while n >= 1000 and i < len(units) - 1:
        n /= 1000; i += 1
    return "%.3g%s" % (n, units[i])

if what == "containers":
    for c in get("/containers/json?all=1"):
        img = c.get("Image") or ""
        iid = short(c.get("ImageID"))
        if not img:
            ref = "<no image>"
        elif short(img) == iid:
            ref = iid   # ID から作ったコンテナ。docker ps も短縮 ID を出す
        else:
            ref = familiar(img)
        print("%s\t%s" % (ref, iid))
elif what == "images":
    for im in get("/images/json"):
        created = datetime.datetime.fromtimestamp(int(im.get("Created") or 0), datetime.timezone.utc)
        # 照合は文字列の大小で比べるので、ここで ISO（UTC）にして渡す。以前は
        # docker images の書式を真似て、シェル側で 1 行ごとに date で直していた
        # （タグの数だけプロセスが立つ。下の「残す」の判定と同じ理由で止めた）
        when = created.strftime("%Y-%m-%dT%H:%M:%S")
        tags = [t for t in (im.get("RepoTags") or []) if t != "<none>:<none>"] or ["<none>:<none>"]
        for t in tags:
            repo, _, tag = t.rpartition(":")
            print("\t".join([repo, tag, short(im.get("Id")), when, human(im.get("Size") or 0)]))
else:
    print("engine_list: 知らない種類 " + what, file=sys.stderr)
    sys.exit(2)
PY
}

case "$MODE" in list|apply) ;; *) echo "usage: $0 list | apply <名乗り>" >&2; exit 2;; esac
[ "$MODE" = list ] || [ -n "$BY" ] || { echo "apply には名乗りが要ります" >&2; exit 2; }

cd "$EDR_REPO"
if [ "$MODE" = apply ] && [ -e .verify-in-progress ]; then
  echo "検証 EC2 の印があります。片付けは別のセッションの作業が終わってから:" >&2
  head -3 .verify-in-progress >&2
  skipped=1; write_metrics; exit 3
fi

containers=$(engine_list containers)
used_refs=$(cut -f1 <<<"$containers" | sort -u)
used_ids=$(cut -f2 <<<"$containers" | sort -u)
# 共有の IMAGE_TAG も含める（compose は *_IMAGE_TAG が無いサービスでこれに落ちる）。
# 1 つも無い .env で grep が 1 を返しても止まらないように || true。
env_tags=$( { grep -hoE '^([A-Z_]+_)?IMAGE_TAG=[^ #]+' .env || true; } | cut -d= -f2 | tr -d "\"'" | sort -u)
cutoff=$(date -u -d "-$MIN_AGE_DAYS days" +%Y-%m-%dT%H:%M:%S)

# repo<TAB>tag<TAB>id<TAB>created(ISO)<TAB>size
raw=$(engine_list images)

# ★**対象外の edr-platform 系を数える。** 接頭辞を足し忘れても、ここが 0 でなく
# なるので外から見える（94 本の updater が 1 か月見えなかったのがこれ）。
untracked=$(printf '%s\n' "$raw" | awk -F'\t' -v m="$UNTRACKED_MARK" -v ps="$REPO_PREFIXES" '
  $2=="<none>" || $1=="" { next }
  index($1,m)==0 { next }
  { n=split(ps,a," "); for (i=1;i<=n;i++) if (index($1,a[i])==1) next; c++ }
  END { print c+0 }')

all=$(printf '%s\n' "$raw" \
  | awk -F'\t' -v ps="$REPO_PREFIXES" '
      $2=="<none>" || $1=="" { next }
      { n=split(ps,a," "); for (i=1;i<=n;i++) if (index($1,a[i])==1) { print; next } }')

# リポジトリごとに、作成時刻の新しい順で最初の KEEP 個の ID
newest_ids=$(printf '%s\n' "$all" | sort -t$'\t' -k1,1 -k4,4r | awk -F'\t' -v k="$KEEP" '
  $1!=r {r=$1; n=0; delete seen}
  !($3 in seen) { seen[$3]=1; if (n<k) print $3; n++ }' | sort -u)

out=$(mktemp); trap 'rm -f "$out"' EXIT
# ★**判定は awk 1 つで行う。プロセスをタグの数だけ起動しない。** 以前は 1 タグ
# ごとに grep -qxF を最大 4 回起動していて、50 タグで 15 秒に 500 件を超える
# 起動になり、検証 EC2 自身の EDR の「短時間の大量プロセス生成」を毎日鳴らして
# いた（2026-12-09〜16 の 8 日で 7 日。12-16 05:48:25Z は grep が 250 件）。
# 条件とその順序は以前と同じ（理由の文言はどこにも出していなかったので持たない）。
# keep は冒頭で 0 に初期化している（write_metrics が読むため）。ここで数え直す。
keep=$(printf '%s\n' "$all" | awk -F'\t' -v OFS='\t' -v out="$out" -v cutoff="$cutoff" \
    -v refs="$used_refs" -v uids="$used_ids" -v envs="$env_tags" -v newest="$newest_ids" '
  function set(str, arr,   n, i, a) { n = split(str, a, "\n"); for (i = 1; i <= n; i++) if (a[i] != "") arr[a[i]] = 1 }
  BEGIN { set(refs, R); set(uids, U); set(envs, E); set(newest, N); k = 0 }
  $1 == "" { next }
  {
    ref = $1 ":" $2
    if ((ref in R) || ($3 in U) || ($2 in E) || ($3 in N) || ($4 > cutoff)) { k++; next }
    split($4, d, "T"); print ref, $3, d[1], $5 > out
  }
  END { close(out); print k }')
n=$(wc -l < "$out"); ids=$(cut -f2 "$out" | sort -u | wc -l)
candidates=$n
echo "残す: $keep タグ ／ 消す候補: $n タグ（イメージ実体 $ids 個）  基準: 新しい $KEEP 世代・$MIN_AGE_DAYS 日以内・.env・使用中は残す"
# ★**対象外を黙らせない。** 「残す」と「消す候補」だけでは、基準の外にあるものは
# 0 と見分けが付かない（updater の 94 本がそうだった）。
[ "$untracked" -gt 0 ] && echo "★対象外の edr-platform 系が $untracked タグあります（REPO_PREFIXES: $REPO_PREFIXES）。接頭辞の足し忘れです"
strip=(sed); for p in $REPO_PREFIXES; do strip+=(-e "s#^$p##"); done
[ "$n" -gt 0 ] && cut -f1,3,4 "$out" | "${strip[@]}" | column -t | head -100
[ "$MODE" = list ] && { echo "（list なので何も消していません）"; write_metrics; exit 0; }
[ "$n" -gt 0 ] || { echo "消すものはありません"; write_metrics; exit 0; }

before=$(df -h / | awk 'NR==2{print $5" 使用・空き "$4}')
saved=~/image-prune-$(date -u +%Y%m%dT%H%M%SZ).list
cp "$out" "$saved"

# ★**消す前に、測った候補数を書いておく。** `set -e` が効いているので、
# `docker rmi` が落ちるとこの先には進まない。書かずに進むと textfile は**前回
# 成功時の candidates=0 のまま**残り、`EDRImagePruneNotKeepingUp` は溜まった
# 候補を一度も見ない —— 気づくのは 3 日後の Stale だけになる（Codex の指摘、
# 2026-12-02）。ここで書けば、失敗した走行でも「候補が N ある」ことは残る。
write_metrics

cut -f1 "$out" | xargs -r docker rmi >/dev/null
after=$(df -h / | awk 'NR==2{print $5" 使用・空き "$4}')
echo "消しました: $n タグ。ディスク $before → $after。一覧は $saved"
removed=$n; ran=1
# 消した後は候補が無くなっているので、候補の指標は 0 にする（次の走行まで 0 のまま
# なのが正しい。消したのに候補が残っていると、警報が「追いついていない」と読む）。
candidates=0
write_metrics
edr-change add --by "$BY" --target "image:edr-platform-*" \
  --change "使われていない古いイメージ $n タグを削除（新しい $KEEP 世代・$MIN_AGE_DAYS 日以内・.env・使用中は残した）。一覧 $saved" \
  --undo "必要な世代は SHA から焼き直す" || true
