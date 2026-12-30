#!/usr/bin/env bash
# 単一ファイルの bind mount が、ホスト側の実体とずれていないかを測る。
#
# ## なぜ要るか
#
# **Docker はファイルの bind mount を inode で結びつける。** ホスト側の
# ファイルが「置き換え」られると（`git checkout`、`sed -i`、新しいファイルを
# 書いて `mv` する——どれも新しい inode になる）、**コンテナは古い実体を
# 掴んだまま**になる。中身を変えた側からは成功したように見え、コンテナを
# 作り直すまで届かない。
#
# 実測 (2026-11-09、検証EC2):
#
#	edr-prometheus  /etc/prometheus/alerts.yml
#	  ホスト   inode 834237  mtime 2026-10-22  438 行
#	  コンテナ inode 828474  mtime 2026-09-15  414 行
#	  起動 2026-09-15T11:42Z（再起動 0 回）
#
#	→ #1562 が 2026-10-20 に足した EDRIngestionPlaintext
#	  （severity: critical、「取り込み口が平文で動いています」）が
#	  **20 日間、一度も読み込まれていなかった。**
#	  Prometheus は読み込んだ分を health=ok と申告するので、画面は健全に見える。
#
#	kizashi-updater  /workspace/.env
#	  コンテナ側は 2026-11-06 の実体。API_IMAGE_TAG / DETECT_IMAGE_TAG /
#	  INGEST_IMAGE_TAG の 3 つが違っていた。updater は承認済みの
#	  `docker compose` 更新を適用するので、**適用した瞬間に 3 サービスが
#	  古い世代へ巻き戻る**（台帳 issue_verify_ec2_image_tag_drift と同じ形）。
#
# この型はこのリポジトリで既に 1 度踏んでいる。`docker-compose.yml` の
# updater の注記にこうある ——「Previously this was a host-mounted bind, which
# broke whenever the host's `docker login` rewrote the file (atomic rename →
# new inode → bind mount kept the old credential)」。`~/.docker/config.json`
# では直したが、**同じ形が他のファイルに残っていた。**
#
# ## 使い方
#
#	SSM_COMMENT="<セッション名> マウントのずれを測る" \
#	  scripts/verify-ec2.sh --script scripts/bind-mount-drift.sh
#
# **報告だけで、何も作り直さない。** 直すにはコンテナを作り直す必要があり、
# それは共有の箱では勝手にやってよい操作ではない（`.verify-in-progress` の
# 確認と変更記録が要る。CLAUDE.md「検証サーバ」節）。
#
# ## 値は出さない
#
# `.env` が対象に入るので、**中身も差分も出さない。** 出すのは sha256 の
# 先頭 12 桁と inode と mtime だけ。鍵名まで見たいときは別の道具で。
#
# 終了コード: 0 = ずれなし / 1 = ずれあり / 2 = 測れなかった
#
# **2 は「一部でも読めなかった」を含む。** 突き合わせが 1 件でも成立していても、
# 読めなかった mount が 1 件あれば部分的な走査である。0 件と不明を同じ緑に
# 寄せると、この道具がいつも緑になる。
set -uo pipefail

if ! command -v docker >/dev/null 2>&1; then
  echo "docker がありません。確かめられていません" >&2
  exit 2
fi

# 動いているコンテナの名前を、Docker Engine API（GET /containers/json）から直に読む。
#
# ★**一覧のために `docker` コマンドの ps を起動しない。** 毎時の検査（drift-textfile.sh）で
# そのプロセス起動が検証サーバ自身の EDR に映り、Sigma の
# 「Container and Orchestration Discovery」（`CommandLine|contains: docker ps`）を
# **open のまま 571 件**溜めていた（2026-12-15 実測。open 7,884 件の約 7%）。
# updater の SnapshotContainerHealth（#1894 の後始末）と同じ直し方で、ルールは緩めない。
#
# ★**`curl --unix-socket` にしないこと。** ソケットのパスがコマンドラインに載り、
# 「コンテナ脱出」のルール（`CommandLine|contains: docker.sock`、level high）に当たる。
# ここは python3 の標準ライブラリで同じソケットに HTTP を話す（パスは標準入力の中）。
#
# 名前の選び方は docker CLI の `{{.Names}}` と同じ: 先頭の `/` を落とし、`/` を含む
# 名前（旧式の --link の別名 `/other/alias`）は飛ばして最初の 1 つを採る。並びも
# API の返す順（docker ps と同じ、新しい順）のまま。DOCKER_HOST が unix:// 以外
# （tcp:// など）なら読まずに失敗する —— 黙って既定のソケットへ繋ぎ替えない。
running_containers() {
  python3 - <<'PY'
import http.client, json, os, socket, sys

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

conn = UnixHTTPConnection("docker", timeout=30)
try:
    conn.request("GET", "/containers/json")
    resp = conn.getresponse()
    body = resp.read()
except OSError as e:
    print("Docker Engine API に繋がりません: %s" % e, file=sys.stderr)
    sys.exit(2)
if resp.status != 200:
    print("Docker Engine API が %d を返しました" % resp.status, file=sys.stderr)
    sys.exit(2)
for c in json.loads(body):
    names = [n[1:] if n.startswith("/") else n for n in (c.get("Names") or [])]
    plain = [n for n in names if "/" not in n]
    picked = plain[0] if plain else ",".join(names)
    if picked:
        print(picked)
PY
}

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 がありません（コンテナの一覧を Docker Engine API から読むのに使う）。確かめられていません" >&2
  exit 2
fi

containers=$(running_containers) || {
  echo "コンテナの一覧を取得できませんでした。確かめられていません" >&2
  exit 2
}
if [ -z "$containers" ]; then
  # **0 件を「ずれなし」と読まない。** 動いていないだけかもしれない。
  echo "動いているコンテナがありません。確かめられていません" >&2
  exit 2
fi

checked=0
drift=0
unknown=0
printf '%-22s %-44s %-13s %-13s %s\n' コンテナ マウント先 ホスト側 コンテナ側 判定

# 定期実行（drift-textfile.sh）のときは区切りごとに間を空ける。まとめて走らせると
# 3 秒で約 200 プロセスを起動し、検証サーバ自身の EDR の「短時間の大量プロセス生成」
# （5 秒で 100 件）を**毎時 1 件**鳴らしていた（2026-11-14〜15 実測）。手で流すときは 0。
pace() { [ "${DRIFT_PACE_SEC:-0}" -gt 0 ] 2>/dev/null && sleep "$DRIFT_PACE_SEC"; return 0; }
for c in $containers; do
  pace
  mounts=$(docker inspect "$c" \
    --format '{{range .Mounts}}{{if eq .Type "bind"}}{{.Source}}|{{.Destination}}{{"\n"}}{{end}}{{end}}' 2>/dev/null) || continue
  while IFS='|' read -r src dst; do
    [ -n "${src:-}" ] || continue
    [ -n "${dst:-}" ] || continue
    # ディレクトリの mount は中のファイルが置き換わっても追随するので、
    # この問題は起きない。**ファイルだけを見る。**
    [ -f "$src" ] || continue

    hs=$(sha256sum "$src" 2>/dev/null | cut -c1-12)
    cs=$(docker exec "$c" sha256sum "$dst" 2>/dev/null | cut -c1-12)

    # ★**読めなかったものを「一致」と書かない。** sha256sum が無い
    # コンテナ（distroless など）では空になるので、そこは「不明」にする。
    if [ -z "$hs" ] || [ -z "$cs" ]; then
      printf '%-22s %-44s %-13s %-13s %s\n' "$c" "$dst" "${hs:--}" "${cs:--}" "不明"
      unknown=$((unknown + 1))
      continue
    fi

    checked=$((checked + 1))
    if [ "$hs" = "$cs" ]; then
      printf '%-22s %-44s %-13s %-13s %s\n' "$c" "$dst" "$hs" "$cs" "一致"
    else
      printf '%-22s %-44s %-13s %-13s %s\n' "$c" "$dst" "$hs" "$cs" "★ずれ"
      drift=$((drift + 1))
      hi=$(stat -c '%i' "$src" 2>/dev/null || echo '-')
      hm=$(stat -c '%y' "$src" 2>/dev/null | cut -c1-19 || echo '-')
      ci=$(docker exec "$c" stat -c '%i' "$dst" 2>/dev/null || echo '-')
      cm=$(docker exec "$c" stat -c '%y' "$dst" 2>/dev/null | cut -c1-19 || echo '-')
      st=$(docker inspect "$c" --format '{{.State.StartedAt}}' 2>/dev/null | cut -c1-19 || echo '-')
      echo "    ホスト   inode=$hi mtime=$hm"
      echo "    コンテナ inode=$ci mtime=$cm（起動 $st）"
      echo "    → $c を作り直すまで、ホスト側の変更は届きません"
    fi
  done <<< "$mounts"
done

echo
echo "単一ファイルの bind mount: 突き合わせ $checked 件 / ずれ $drift 件 / 不明 $unknown 件"

if [ "$checked" -eq 0 ]; then
  # **「ずれ 0」ではなく「測れていない」。** 突き合わせが 1 件も
  # 成立しなかったのに緑を返すと、この道具が居なくなる。
  echo "1 件も突き合わせられませんでした。確かめられていません" >&2
  exit 2
fi

if [ "$drift" -gt 0 ]; then
  echo
  echo "直すには、ずれているコンテナを作り直します（例）:"
  echo "    docker compose up -d --force-recreate --no-deps <サービス名>"
  echo "**先に ~/edr-platform/.verify-in-progress を確かめ、終わったら変更記録を 1 行書くこと**"
  echo "（CLAUDE.md「検証サーバ」節 / docs/ops/検証EC2の変更記録.md）"
  exit 1
fi

if [ "$unknown" -gt 0 ]; then
  # ★**一部でも読めなかったら「ずれなし」と言わない。**
  # 読めなかった mount も古い実体を掴んでいるかもしれないので、
  # 突き合わせが 1 件でも成立していても、それは部分的な走査である。
  # 0 件と不明を同じ緑に寄せると、この道具が「いつも緑」になる。
  echo
  echo "読めなかった mount が $unknown 件あります（sha256sum の無いコンテナなど）。"
  echo "**その $unknown 件については確かめられていません。** 中で測れる手段"
  echo "（docker cp して手元で突き合わせる等）で個別に見てください"
  exit 2
fi

exit 0
