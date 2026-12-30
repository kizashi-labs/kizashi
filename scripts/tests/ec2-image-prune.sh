#!/usr/bin/env bash
# scripts/ec2-image-prune.sh が、消してはいけないものを消さず、**どの出口でも
# 指標を書く**かを測る。
#
# 偽の docker と edr-change を PATH に置くので、**本物の docker にも検証 EC2 にも
# 触らない**（偽物は呼ばれた引数をそのまま記録するだけ）。使い捨ての HOME に
# ~/edr-platform を建てて印を置く。
#
# 固定したい性質:
#   1. 既定（list）は何も消さない。**それでも指標は書く**
#   2. apply には名乗りが要る
#   3. 印があれば apply を見送る。**それでも指標を書き、skipped を 1 にする**
#   4. 使用中・.env が指す・新しい KEEP 世代・MIN_AGE_DAYS 日以内は残す
#   5. apply で消したら removed / ran を立て、候補は 0 に戻す
#   6. 消すものが無ければ docker rmi を打たない。**それでも指標は書く**
#   4b. ★指標の値が list の出力と一致する（kept_tags / candidates）
#   4c. ★既定の MIN_AGE_DAYS が 3 日である（タイマーは環境変数を渡さない）。
#       **年齢の判定を KEEP と切り離して測る**（切り離さないと既定 0 でも緑になる）
#   6b. ★docker rmi が失敗しても、測った候補数は指標に残る（Codex の指摘）
#   7. 対象は REPO_PREFIX のイメージだけ（他人のイメージに触らない）
#
# ★**タイマー化で「どの出口でも書く」が要件になった。** 書かない出口が 1 つ
# あると、そこを通ったときだけ系列が古いままになり、EDRImagePruneStale が
# 「止まっている」と誤って鳴る／本当に止まったときと区別が付かない。
#
# ★**値そのものを、人間向けの出力と突き合わせること。** 2026-12-02 の投入で
# `kept_tags 0` を書いていた —— 集計は既存の `keep` に入るのに、write_metrics が
# `kept` という**別名**を読んでいた（初期値 0 のまま）。`list` の出力は
# 「残す: 71 タグ」と正しく言っていたので、**人間向けの文と指標が食い違っていた**。
# 指標名は正しいので、`EXPORTERS` の接頭辞検査も名前ごとの突き合わせも素通りする
# （どちらも「名前が在るか」しか見ない）。**値を測る試験だけが捕まえられる。**
#
# ★**指標の判定は必ず行頭固定（grep -q '^kizashi_…'）にすること。**
# textfile には `# HELP kizashi_image_prune_skipped 1 if apply stood down…` の
# ような注記が入る。固定しないと**注記の方に当たって、値を一度も測らずに通る。**
# 2026-11-24 にビルドキャッシュ側で 3 件がこれで空振りしていた（CLAUDE.md の
# 走査ゲートの注意と同じ形）。
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"
TOOL="$root/scripts/ec2-image-prune.sh"
VM="$root/scripts/verify-marker.sh"
PREFIX="ghcr.io/kizashi-labs/kizashi-"

pass=0; fail=0
ok() { pass=$((pass+1)); echo "  ok   $1"; }
ng() { fail=$((fail+1)); echo "  NG   $1"; }

# ── 偽の docker・Engine API・edr-change ─────────────────────────────────
# 一覧は偽の Engine API（箱ごとの unix ソケット）が返す:
#   GET /images/json          $FAKE_DIR/images の行（repo<TAB>tag<TAB>id<TAB>created<TAB>size）
#   GET /containers/json?all=1 $FAKE_DIR/used（1 行 1 参照）。無ければ空
# ★**偽の docker は ps / images に答えない。** 道具は検証 EC2 の自分の EDR を鳴らさない
# よう、`docker ps` / `docker images` を起動しない（2026-12-16）。戻れば一覧が空になる。
T_ALL=$(mktemp -d)
trap 'for p in $(cat "$T_ALL/pids" 2>/dev/null); do kill "$p" 2>/dev/null; done; rm -rf "$T_ALL"' EXIT
cat >"$T_ALL/engine.py" <<'PY'
import datetime, hashlib, http.server, json, os, re, socketserver, sys

box = sys.argv[1]
def hid(s):
    return "sha256:" + hashlib.sha256(s.encode()).hexdigest()
def rows():
    out = []
    with open(os.path.join(box, "images")) as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) >= 5 and p[0]:
                out.append(p)
    return out
def size(s):
    m = re.match(r"([0-9.]+)([kMGT]?B)", s)
    return int(float(m.group(1)) * {"B": 1, "kB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}[m.group(2)])

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(os.path.join(box, "api-calls"), "a") as f:
            f.write(self.path + "\n")
        if self.path == "/images/json":
            by = {}
            for repo, tag, i, created, sz in (r[:5] for r in rows()):
                ts = int(datetime.datetime.strptime(created.removesuffix(" UTC"), "%Y-%m-%dT%H:%M:%S")
                         .replace(tzinfo=datetime.timezone.utc).timestamp())
                im = by.setdefault(i, {"Id": hid(i), "RepoTags": [], "Created": ts, "Size": size(sz)})
                im["RepoTags"].append("%s:%s" % (repo, tag))
            body = list(by.values())
        elif self.path == "/containers/json?all=1":
            ids = {"%s:%s" % (r[0], r[1]): r[2] for r in rows()}
            body = []
            with open(os.path.join(box, "used")) as f:
                for ref in f.read().split():
                    # ダイジェスト付きの参照には別の ID を返す。残るなら、参照の読み方
                    # （@sha256:… を外す）だけで残ったことになる
                    body.append({"Image": ref, "ImageID": hid(ids.get(ref, ref))})
        else:
            self.send_response(404); self.end_headers(); return
        b = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a):
        pass

class S(socketserver.UnixStreamServer):
    def get_request(self):
        req, _ = super().get_request()
        return req, ("local", 0)

S(os.path.join(box, "docker.sock"), H).serve_forever()
PY

newbox() {
  local h; h=$(mktemp -d)
  mkdir -p "$h/edr-platform" "$h/bin" "$h/out"
  : >"$h/log"; : >"$h/images"; : >"$h/used"
  printf 'API_IMAGE_TAG=local-pinned\n' > "$h/edr-platform/.env"
  python3 "$T_ALL/engine.py" "$h" </dev/null >/dev/null 2>&1 &
  echo $! >> "$T_ALL/pids"
  for _ in $(seq 50); do [ -S "$h/docker.sock" ] && break; sleep 0.1; done
  cat >"$h/bin/docker" <<'FAKE'
#!/usr/bin/env bash
printf 'docker %s\n' "$*" >> "$FAKE_LOG"
case "${1:-} ${2:-}" in
  "rmi "*)       [ -e "$FAKE_DIR/rmi-fails" ] && exit 1; : ;;
esac
exit 0
FAKE
  cat >"$h/bin/edr-change" <<'FAKE'
#!/usr/bin/env bash
printf 'edr-change %s\n' "$*" >> "$FAKE_LOG"
FAKE
  cat >"$h/bin/column" <<'FAKE'
#!/usr/bin/env bash
cat
FAKE
  chmod +x "$h/bin/docker" "$h/bin/edr-change" "$h/bin/column"
  echo "$h"
}
# img <home> <tag> <日付 YYYY-MM-DDTHH:MM:SS> [repo 接尾辞]
img() {
  local h="$1" tag="$2" created="$3" suffix="${4:-server-api}"
  printf '%s%s\t%s\t%s\t%s\t357MB\n' "$PREFIX" "$suffix" "$tag" "id-$suffix-$tag" "$created" >> "$h/images"
}
run() {
  local h="$1"; shift
  HOME="$h" EDR_REPO="$h/edr-platform" EDR_IMAGE_PRUNE_OUT="$h/out/i.prom" \
    FAKE_DIR="$h" FAKE_LOG="$h/log" PATH="$h/bin:$PATH" DOCKER_HOST="${DOCKER_HOST_OVERRIDE:-unix://$h/docker.sock}" \
    bash "$TOOL" "$@" >"$h/stdout" 2>&1
  echo $?
}
metric()  { grep -q "^$2" "$1/out/i.prom" 2>/dev/null; }
haveout() { [ -s "$1/out/i.prom" ]; }
rmid()    { grep -q 'docker rmi' "$1/log"; }
mark()    { HOME="$1" bash "$VM" claim "$2" "試験" >/dev/null 2>&1; }
old()     { date -u -d '-30 days' +%Y-%m-%dT%H:%M:%S; }
new()     { date -u -d '-1 day'   +%Y-%m-%dT%H:%M:%S; }
# ★**既定（3 日）の境界の内と外。** old/new だけでは既定値を測れない
# （-1 日はどの既定でも残り、-30 日はどの既定でも消える）。4c で使う。
#
# ★**境界のすぐ外に寄せるのは、3 を 2 や 4 と区別するため。** -5 日 のような遠い値だと
# 「既定は 5 日未満」までしか言えず、**0 や 1 まで縮んだことを見逃す**。
#
# ★**外側は -4 日では足りない（実測 2026-12-08）。** -4 日に置くと既定 4 でも緑に
# なり、「3 か 4」までしか絞れない。**3 日をわずかに超える**位置に置くと、
# 既定 4 では残ってしまうので赤になる。これで 0/1/2/4/5/7 のすべてが赤になる。
inside()  { date -u -d '-2 days'           +%Y-%m-%dT%H:%M:%S; }
outside() { date -u -d '-3 days -1 hour'   +%Y-%m-%dT%H:%M:%S; }

echo "== 1. 既定（引数なし）は何も消さない。それでも指標は書く"
h=$(newbox); img "$h" local-aaa "$(old)"; img "$h" local-bbb "$(old)"
img "$h" local-c1 "$(old)" server-detect; img "$h" local-c2 "$(old)" server-detect
rc=$(run "$h")
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
rmid "$h" && ng "★list で docker rmi を打った" || ok "docker rmi を打っていない"
haveout "$h" && ok "指標を書いた（list でも書く）" || ng "★list で指標を書いていない。Stale が誤って鳴る"
metric "$h" 'kizashi_image_prune_ran 0' && ok "ran=0（消していない）" || { ng "ran の値がおかしい"; cat "$h/out/i.prom"; }
metric "$h" 'kizashi_image_prune_removed_tags 0' && ok "removed_tags=0" || ng "removed_tags の値がおかしい"
metric "$h" 'kizashi_image_prune_skipped 0' && ok "skipped=0（見送りではない）" || ng "skipped の値がおかしい"
grep -q '^kizashi_image_prune_last_run_timestamp_seconds [0-9]' "$h/out/i.prom" \
  && ok "走った時刻を書いた" || ng "★時刻を書いていない。Stale が測れない"
rm -rf "$h"

echo "== 2. apply には名乗りが要る"
h=$(newbox); img "$h" local-aaa "$(old)"
rc=$(run "$h" apply)
[ "$rc" = 2 ] && ok "名乗りなしは終了コード 2" || ng "終了コード $rc（期待 2）"
rmid "$h" && ng "★名乗りなしで docker rmi を打った" || ok "docker rmi を打っていない"
rm -rf "$h"

echo "== 3. ★印があれば見送る。それでも指標を書き、skipped を 1 にする"
h=$(newbox); img "$h" local-aaa "$(old)"; img "$h" local-bbb "$(old)"
img "$h" local-c1 "$(old)" server-detect; img "$h" local-c2 "$(old)" server-detect
mark "$h" other
rc=$(run "$h" apply me)
[ "$rc" = 3 ] && ok "終了コード 3（見送り。失敗ではない）" || { ng "終了コード $rc（期待 3）"; cat "$h/stdout"; }
rmid "$h" && ng "★印があるのに docker rmi を打った（他人が固定している世代を消す）" || ok "docker rmi を打っていない"
haveout "$h" && ok "指標を書いた（見送りでも書く）" \
  || ng "★見送りで指標を書いていない。**EDRImagePruneSkipped が永久に沈黙する**"
metric "$h" 'kizashi_image_prune_skipped 1' && ok "skipped=1（見送りを鳴らせる）" || { ng "★skipped を立てていない"; cat "$h/out/i.prom"; }
rm -rf "$h"

echo "== 4. 残す基準（使用中・.env・新しい KEEP 世代・MIN_AGE_DAYS 日以内）"
h=$(newbox)
img "$h" local-inuse  "$(old)"            # コンテナが使用
img "$h" local-pinned "$(old)"            # .env が指す
img "$h" local-recent "$(new)"            # 7 日以内
img "$h" local-old1 "$(old)"; img "$h" local-old2 "$(old)"; img "$h" local-old3 "$(old)"
img "$h" local-old4 "$(old)"; img "$h" local-old5 "$(old)"
printf '%sserver-api:local-inuse\n' "$PREFIX" > "$h/used"
rc=$(KEEP=1 MIN_AGE_DAYS=7 run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
grep -q 'local-inuse' "$h/stdout" && grep -A100 '消しました' "$h/stdout" | grep -q 'local-inuse' \
  && ng "★使用中のイメージを消した" || ok "使用中は残した"
for t in local-inuse local-pinned local-recent; do
  grep -qF "docker rmi" "$h/log" && grep -qF "$t" <(grep 'docker rmi' "$h/log") \
    && ng "★$t を消した（残す基準に当たるのに）" || ok "$t は消していない"
done
rm -rf "$h"

echo "== 4b. ★指標の値が list の出力と一致する（別名を読んでいないか）"
# 2026-12-02 の投入で踏んだ: 集計は `keep` に入るのに write_metrics が `kept` を
# 読んでいて、**指標名は正しいのに値だけが 0** だった。list は「残す: 71 タグ」と
# 正しく出していたので、人間向けの文と指標が食い違っていた。
h=$(newbox)
img "$h" local-r1 "$(new)"; img "$h" local-r2 "$(new)"      # 7 日以内 → 残す
img "$h" local-o1 "$(old)"; img "$h" local-o2 "$(old)"      # 古い → KEEP=1 で 1 つ残る
rc=$(KEEP=1 run "$h" list)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
# list の 1 行目から「残す: N タグ ／ 消す候補: M タグ」を取り出して指標と比べる
line=$(grep -m1 '^残す:' "$h/stdout")
n_keep=$(sed -E 's/^残す: ([0-9]+) タグ.*/\1/' <<<"$line")
n_cand=$(sed -E 's/.*消す候補: ([0-9]+) タグ.*/\1/' <<<"$line")
[ -n "$n_keep" ] && [ "$n_keep" -gt 0 ] && ok "list は残す数を $n_keep と出した" \
  || { ng "list の出力から残す数を読めない: $line"; }
metric "$h" "kizashi_image_prune_kept_tags $n_keep" \
  && ok "kept_tags が list と一致（$n_keep）" \
  || { ng "★kept_tags が list の「残す: $n_keep タグ」と食い違う。**値が嘘**"; grep '^kizashi_image_prune_kept_tags' "$h/out/i.prom"; }
metric "$h" "kizashi_image_prune_candidates $n_cand" \
  && ok "candidates が list と一致（$n_cand）" \
  || { ng "★candidates が list の「消す候補: $n_cand タグ」と食い違う"; grep '^kizashi_image_prune_candidates' "$h/out/i.prom"; }
rm -rf "$h"

echo "== 4c. ★既定の MIN_AGE_DAYS が 3 日である（環境変数を渡さない経路）"
# **既定値を固定している検査がどこにも無かった。** 他の件はどれも
# `MIN_AGE_DAYS=7` を明示して呼んでいるので、本体の既定を何に戻しても緑のままで、
# **日次タイマーだけが静かに緩む**（タイマーは環境変数を渡さない）。
#
# 2026-12-08 に 7 → 3 にした。理由は本体の冒頭（毎日 5 サービス焼く箱では 7 日の
# 窓で 160 タグ・57.83 GB が常駐し、タイマーが追いついていても 75.4% で張り付いて
# DiskSpaceLow が鳴り続けていた）。**縮めても戻せる床は KEEP 世代が作っている。**
#
# ★**年齢の判定を、KEEP と切り離して測ること（Codex の指摘、2026-12-08）。**
# 最初の形は `local-n1`（-1 日）と `local-m*`（-5 日）を KEEP=1 で回していた。
# **`local-n1` は同じリポジトリで最新なので KEEP に守られており**、「残った」は
# 年齢を一度も通っていなかった —— **既定を 0 にしても 41 件すべて緑**だった。
# 「既定が 3 より小さくなっていない」を測れていなかったので、半分だけの錠だった。
#
# 形を 3 つ変えた:
#   1. KEEP を吸う分（local-keep）を別に置き、**測る側を KEEP の外に出す**
#   2. 年齢は**境界の内とすぐ外**（-2 日 / -3 日 1 時間）にして、3 を 2 とも 4 とも
#      区別する。★外を -4 日に置くと**既定 4 でも緑**で、「3 か 4」までしか絞れない
#      （実測）。いまは 0/1/2/4/5/7 のすべてで赤になることを確かめてある
#   3. 対照を 1 本足す（MIN_AGE_DAYS=1 で -2 日が消えること）。これが通らないと、
#      1 の仕込みが崩れて測る側がまた KEEP に守られている
h=$(newbox)
img "$h" local-keep "$(new)"     # -1 日。KEEP=1 の 1 枠をこれが取る
img "$h" local-in   "$(inside)"  # -2 日。既定 3 なら**年齢だけ**で残る
img "$h" local-out  "$(outside)" # -3 日 1 時間。既定 3 なら消える
rc=$(KEEP=1 run "$h" apply me)                          # ★MIN_AGE_DAYS を渡さない
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
if grep -q 'docker rmi' "$h/log"; then
  grep 'docker rmi' "$h/log" | grep -q 'local-out' \
    && ok "境界のすぐ外（-3 日 1 時間）を消した（既定は 3 日以下）" \
    || { ng "★-3 日 1 時間前のものが残った。**既定の MIN_AGE_DAYS が 3 より大きい。**
    日次タイマーは環境変数を渡さないので、ここが緩むとタイマーだけが緩む"; grep 'docker rmi' "$h/log"; }
  grep 'docker rmi' "$h/log" | grep -q 'local-in' \
    && { ng "★境界の内（-2 日）を消した。**既定が 3 より小さい。**
    これは KEEP とは無関係に年齢で残るべきもの（KEEP の枠は local-keep が取っている）"; grep 'docker rmi' "$h/log"; } \
    || ok "境界の内（-2 日）は残した（既定は 2 日より大きい）"
else
  ng "★-3 日 1 時間前の候補があるのに rmi を打っていない（既定が緩んでいる）"
  ng "（上と同じ原因。-2 日の判定は測れていない）"
fi
rm -rf "$h"

# ★対照。**この 1 本が、上の「-2 日は残した」を意味のある判定にしている。**
# 落ちたら local-in が KEEP に守られているので、上は年齢を測っていない。
h=$(newbox)
img "$h" local-keep "$(new)"; img "$h" local-in "$(inside)"
rc=$(KEEP=1 MIN_AGE_DAYS=1 run "$h" apply me)
grep -q 'docker rmi' "$h/log" && grep 'docker rmi' "$h/log" | grep -q 'local-in' \
  && ok "対照: 窓を 1 日にすると -2 日は消える（KEEP に守られていない）" \
  || { ng "★対照が通らない（終了コード $rc）。**local-in が KEEP に守られている** ——
  上の「-2 日は残した」は年齢を測っていない（Codex が指摘したのはこの形）"; cat "$h/log"; }
rm -rf "$h"

echo "== 5. apply で消したら removed / ran を立て、候補は 0 に戻す"
h=$(newbox)
img "$h" local-k1 "$(old)"                              # KEEP=1 で残る
for t in local-d1 local-d2 local-d3; do img "$h" "$t" "$(old)"; done
rc=$(KEEP=1 run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
rmid "$h" && ok "docker rmi を打った" || { ng "★消す候補があるのに docker rmi を打っていない"; cat "$h/stdout"; }
metric "$h" 'kizashi_image_prune_ran 1' && ok "ran=1" || { ng "ran を立てていない"; cat "$h/out/i.prom"; }
grep -qE '^kizashi_image_prune_removed_tags [1-9]' "$h/out/i.prom" \
  && ok "removed_tags が 1 以上" || { ng "★removed_tags を立てていない"; cat "$h/out/i.prom"; }
metric "$h" 'kizashi_image_prune_candidates 0' \
  && ok "候補を 0 に戻した（消したのに溜まっていると NotKeepingUp が誤報する）" \
  || { ng "★候補を 0 に戻していない"; cat "$h/out/i.prom"; }
grep -q 'edr-change add' "$h/log" && ok "edr-change に記録した" || ng "★記録していない"
rm -rf "$h"

echo "== 6. 消すものが無ければ rmi を打たない。それでも指標は書く"
h=$(newbox); img "$h" local-only "$(new)"   # 7 日以内なので残る
rc=$(run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
rmid "$h" && ng "★消すものが無いのに docker rmi を打った" || ok "docker rmi を打っていない"
haveout "$h" && ok "指標を書いた" || ng "★指標を書いていない。この出口だけ系列が古くなる"
metric "$h" 'kizashi_image_prune_ran 0' && ok "ran=0" || ng "ran の値がおかしい"
rm -rf "$h"

echo "== 6b. ★docker rmi が失敗しても、測った候補数は指標に残る"
# Codex の指摘（2026-12-02）。`set -euo pipefail` なので rmi が落ちると
# write_metrics に到達しない。書かずに進むと textfile は**前回成功時の
# candidates=0 のまま**残り、EDRImagePruneNotKeepingUp が溜まった候補を
# 一度も見ない —— 気づくのは 3 日後の Stale だけになる。
h=$(newbox)
img "$h" local-k1 "$(old)"
for t in local-d1 local-d2 local-d3; do img "$h" "$t" "$(old)"; done
touch "$h/rmi-fails"
rc=$(KEEP=1 run "$h" apply me)
[ "$rc" != 0 ] && ok "rmi の失敗で終了コードが 0 でない（失敗を隠さない）" || ng "★rmi が失敗したのに終了コード 0"
haveout "$h" && ok "指標を書いた（失敗でも書く）" \
  || ng "★rmi の失敗で指標を書いていない。**溜まった候補を NotKeepingUp が見ない**"
grep -qE '^kizashi_image_prune_candidates [1-9]' "$h/out/i.prom" \
  && ok "測った候補数が残っている（0 で上書きしていない）" \
  || { ng "★候補数が残っていない。前回の 0 のままだと誤って「追いついている」と読む"; cat "$h/out/i.prom"; }
metric "$h" 'kizashi_image_prune_ran 0' \
  && ok "ran=0（消せていないので立てない）" || { ng "★消せていないのに ran を立てた"; cat "$h/out/i.prom"; }
rm -rf "$h"

echo "== 7. 対象は REPO_PREFIX のイメージだけ（他人のイメージに触らない）"
h=$(newbox)
img "$h" local-mine "$(old)"; img "$h" local-mine2 "$(old)"
printf 'nginx\t1.25\tid-nginx\t%s UTC\t180MB\n' "$(old)" >> "$h/images"
printf 'postgres\t16\tid-pg\t%s UTC\t400MB\n' "$(old)" >> "$h/images"
rc=$(KEEP=1 run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
if grep -q 'docker rmi' "$h/log"; then
  grep 'docker rmi' "$h/log" | grep -qE 'nginx|postgres' \
    && { ng "★他人のイメージ（nginx/postgres）を消した"; grep 'docker rmi' "$h/log"; } \
    || ok "他人のイメージには触っていない"
else
  ng "★消す候補があるのに rmi を打っていない"
fi
rm -rf "$h"

echo "== 7b. ★ローカル名（edr-platform-updater）も対象である"
# 2026-12-09 に見つけた穴。接頭辞が ghcr の 1 つきりだったので、compose がローカル名
# で焼く updater は**基準の外**にあり、11-09 から 94 タグ溜まっていた。
# **「残す 75 タグ」という出力からは見えなかった** —— 対象外は 0 と区別が付かない。
h=$(newbox)
# ローカル名で 3 本。古いものが 2 本、新しいものが 1 本（KEEP=1 の枠を取る）。
printf 'edr-platform-updater\tlocal-new\tid-u-new\t%s UTC\t302MB\n'  "$(new)" >> "$h/images"
printf 'edr-platform-updater\tlocal-old1\tid-u-old1\t%s UTC\t302MB\n' "$(old)" >> "$h/images"
printf 'edr-platform-updater\tlocal-old2\tid-u-old2\t%s UTC\t302MB\n' "$(old)" >> "$h/images"
rc=$(KEEP=1 run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
if grep -q 'docker rmi' "$h/log"; then
  rmi=$(grep 'docker rmi' "$h/log")
  grep -q 'local-old1' <<<"$rmi" && grep -q 'local-old2' <<<"$rmi" \
    && ok "ローカル名の古い 2 本を消した（接頭辞に ghcr 以外も入っている）" \
    || { ng "★ローカル名の古いものが残った。**REPO_PREFIXES に 'edr-platform-' が無い。**
    updater は compose がローカル名で焼くので、ここが抜けると 1 本も消えない（94 本溜まった形）"; echo "$rmi"; }
  grep -q 'local-new' <<<"$rmi" \
    && { ng "★ローカル名でも KEEP が効いていない（最新の 1 本を消した）"; echo "$rmi"; } \
    || ok "ローカル名でも新しい世代は残る"
else
  ng "★ローカル名の古い候補があるのに rmi を打っていない（対象外のまま）"
  ng "（上と同じ原因。KEEP の判定は測れていない）"
fi
rm -rf "$h"

echo "== 7c. ★対象外の edr-platform 系を数えて出す（次の穴を見えるようにする）"
# 接頭辞に当たらないのに「うちのもの」と分かる綴り（別レジストリに押したものなど）。
# **数えるだけ。消さない。** 消す側に入れると、接頭辞の意味が無くなる。
h=$(newbox)
img "$h" local-mine "$(old)"; img "$h" local-mine2 "$(old)"
printf 'myreg.example.com/edr-platform-server-api\tlocal-x1\tid-x1\t%s UTC\t357MB\n' "$(old)" >> "$h/images"
printf 'myreg.example.com/edr-platform-server-api\tlocal-x2\tid-x2\t%s UTC\t357MB\n' "$(old)" >> "$h/images"
printf 'nginx\t1.25\tid-nginx\t%s UTC\t180MB\n' "$(old)" >> "$h/images"
rc=$(KEEP=1 run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
metric "$h" 'kizashi_image_prune_untracked_tags 2' \
  && ok "対象外を 2 と数えた（nginx は数えない）" \
  || { ng "★対象外の数が合わない。**基準の穴が指標に出ない**（updater の 94 本が
  1 か月見えなかったのがこの形）"; grep '^kizashi_image_prune_untracked_tags' "$h/out/i.prom"; }
grep -q '★対象外の edr-platform 系が 2 タグ' "$h/stdout" \
  && ok "人間向けの出力にも出した" \
  || { ng "★出力に出ていない。指標だけだと、手で打った人は気づけない"; cat "$h/stdout"; }
if grep -q 'docker rmi' "$h/log"; then
  grep 'docker rmi' "$h/log" | grep -q 'myreg.example.com' \
    && { ng "★対象外のものを消した（数えるだけのはず）"; grep 'docker rmi' "$h/log"; } \
    || ok "対象外には触っていない"
else
  ng "★消す候補があるのに rmi を打っていない"
fi
rm -rf "$h"

echo "== 7d. ★対象外が無ければ 0 を書く（書かないと「消えた」と区別できない）"
h=$(newbox); img "$h" local-only "$(new)"
rc=$(run "$h" list)
metric "$h" 'kizashi_image_prune_untracked_tags 0' && ok "untracked_tags=0 を書いた" \
  || { ng "★0 のときに書いていない"; cat "$h/out/i.prom"; }
grep -q '★対象外の' "$h/stdout" && ng "★対象外が 0 なのに警告を出した" || ok "0 のときは黙る"
rm -rf "$h"

echo "== 8. ★docker ps / docker images を起動しない（検証 EC2 の自分の EDR を鳴らさない）"
# 2026-12-09〜15、このタイマーが毎日 `docker ps -a --format {{.Image}}`・`docker ps -aq`・
# `docker images --no-trunc=false …` を起動し、Sigma「Container and Orchestration
# Discovery」に当たっていた。一覧は Engine API から読む。**判定は前と同じであること。**
h=$(newbox)
img "$h" local-inuse "$(old)"; img "$h" local-dig "$(old)"; img "$h" local-new "$(new)"
img "$h" local-d1 "$(old)"; img "$h" local-d2 "$(old)"
# 使用中の参照はダイジェスト付きでも同じ repo:tag として読む（docker ps の {{.Image}} と同じ）
printf '%sserver-api:local-inuse\n%sserver-api:local-dig@sha256:%064d\n' "$PREFIX" "$PREFIX" 0 > "$h/used"
rc=$(KEEP=1 run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
grep -qE '^docker (ps|images)' "$h/log" \
  && { ng "★docker ps / docker images を起動した"; grep -E '^docker (ps|images)' "$h/log"; } \
  || ok "docker ps / docker images を 1 回も起動しない"
grep -qE '^docker inspect' "$h/log" && ng "★コンテナごとに docker inspect を起動した（API の ImageID で足りる）" \
  || ok "docker inspect も起動しない"
[ "$(sort "$h/api-calls" | tr '\n' ' ')" = "/containers/json?all=1 /images/json " ] \
  && ok "一覧は GET /containers/json?all=1 と GET /images/json から読む" \
  || { ng "★API の問い方が違う"; cat "$h/api-calls"; }
rmi=$(grep 'docker rmi' "$h/log" || true)
for t in local-inuse local-dig local-new; do
  grep -q "$t" <<<"$rmi" && ng "★$t を消した（使用中・ダイジェスト付きの使用中・新しい世代）" || ok "$t は残した"
done
grep -q 'local-d1' <<<"$rmi" && grep -q 'local-d2' <<<"$rmi" && ok "古い 2 本は消した（判定は前と同じ）" \
  || { ng "★古い 2 本を消していない"; echo "$rmi"; cat "$h/stdout"; }
# list の表は前と同じ形（日付と大きさ）。大きさは docker images の SIZE と同じ 10 進表記
grep -qE "local-d1[[:space:]]+$(date -u -d '-30 days' +%Y-%m-%d)[[:space:]]+357MB" "$h/stdout" \
  && ok "表の日付と大きさが docker images と同じ形（357MB）" || { ng "★表の形が違う"; cat "$h/stdout"; }
rm -rf "$h"

h=$(newbox); img "$h" local-aaa "$(old)"; img "$h" local-bbb "$(old)"
rc=$(DOCKER_HOST_OVERRIDE="unix://$h/none.sock" KEEP=1 run "$h" apply me)
[ "$rc" != 0 ] && ok "Engine API に繋がらなければ 0 で終わらない（空の一覧を「使用中なし」と読まない）" \
  || { ng "★繋がらないのに終了コード 0"; cat "$h/stdout"; }
rmid "$h" && ng "★一覧を読めないのに docker rmi を打った" || ok "一覧を読めなければ何も消さない"
rm -rf "$h"

echo "== 9. ★タグの数だけプロセスを起動しない（短時間の大量プロセス生成を鳴らさない）"
# 2026-12-09〜16、「残す」の判定が 1 タグごとに grep -qxF を最大 4 回、日付の変換に
# date を 1 回起動していて、50 タグで 15 秒に 500 件を超える起動になり、検証 EC2 自身の
# EDR の「[BEHAVIORAL] 短時間の大量プロセス生成」を 8 日で 7 日鳴らしていた。
# 起動数がタグの数に比例しないこと（3 タグと 60 タグで同じ）を測る。
REAL_GREP=$(command -v grep); REAL_DATE=$(command -v date)
spawns() {  # spawns <タグ数> → grep と date の起動回数
  local h n="$1" i; h=$(newbox)
  for i in $(seq "$n"); do img "$h" "local-t$i" "$(old)"; done
  printf '#!/usr/bin/env bash\necho grep >> "%s/spawn"\nexec "%s" "$@"\n' "$h" "$REAL_GREP" > "$h/bin/grep"
  printf '#!/usr/bin/env bash\necho date >> "%s/spawn"\nexec "%s" "$@"\n' "$h" "$REAL_DATE" > "$h/bin/date"
  chmod +x "$h/bin/grep" "$h/bin/date"; : > "$h/spawn"
  local rc; rc=$(KEEP=1 run "$h" list)
  [ "$rc" = 0 ] || { echo "rc=$rc" >&2; cat "$h/stdout" >&2; }
  "$REAL_GREP" -q "消す候補: $((n - 1)) タグ" "$h/stdout" || { echo "判定が違う" >&2; cat "$h/stdout" >&2; }
  wc -l < "$h/spawn"; rm -rf "$h"
}
few=$(spawns 3); many=$(spawns 60)
[ "$few" = "$many" ] \
  && ok "grep・date の起動はタグの数によらない（3 タグ: $few 回、60 タグ: $many 回）" \
  || ng "★起動がタグの数に比例する（3 タグ: $few 回、60 タグ: $many 回）。1 タグごとに外部コマンドを起動している"

echo
total=$((pass + fail))
if [ "$fail" -gt 0 ]; then
  echo "$fail 件が意図と違います（$total 件中）"
  exit 1
fi
echo "$pass 件すべて意図どおりです"
