#!/usr/bin/env bash
# drift-textfile.sh — 反映状態のずれを測る 2 本を走らせ、結果を node-exporter の
# textfile 形式で書く。deploy/drift-check/ の timer が 1 時間ごとに起こす。
#
# 使い方: scripts/drift-textfile.sh <出力先 .prom>
#   例:   scripts/drift-textfile.sh /var/lib/edr-drift/edr_drift.prom
#
#   config  scripts/config-drift.sh        作業ツリーの設定・api が読むルールパック・
#                                          Prometheus が読んでいるファイル
#   build   scripts/service-build-drift.sh api / ingestion / detection の世代
#   bindmount scripts/bind-mount-drift.sh  ファイル単体の bind mount がホストとずれていないか
#                                          （台帳 P4-25 の 18 件と .env。置き換えても届かない型）
#   agentauth scripts/agent-rest-auth-drift.sh 端末向け REST（heartbeat）の認証が enforce で
#                                          効いているか（無トークンの要求への返答の文言で測る）
#
# 出す指標（警報は deploy/prometheus/rules/edr-infra-alerts.yml の edr_drift）:
#   kizashi_drift_ok{check}                     1 = 揃っている / 0 = ずれている・読めない
#   kizashi_drift_problems{check}               NG の行数
#   kizashi_drift_problem{check,id}             NG 1 行につき 1。id は文面から作る
#                                                 （時刻・数・SHA を落としてハッシュ）
#   kizashi_drift_last_run_timestamp_seconds    この検査が最後に走った時刻
#   kizashi_drift_env_tag_reported              build の検査が .env 照合の内訳を出したか
#                                                 （0 = 写された道具が古い）
#   kizashi_drift_env_tag_checked{service}      そのサービスの .env のタグを実体と
#                                                 照合したか（0 = 見ていない）
#
# なぜ要るか（2026-11-12、検証 EC2）: 1 日で 3 つの層がずれた（作業ツリー 617 コミット
# 遅れ・ファイル単体 mount の古い prometheus.yml・api が読むルールパック）。どれも
# healthy・「読み込みました」のままで、**人が道具を走らせたときにだけ**見つかった。
#
# 各道具の出力はそのまま標準出力へ流す（systemd なら journal に残る）。
# 書き込みは同じディレクトリの一時ファイルから mv（node-exporter が半端な中身を読まない）。
set -u

out="${1:-}"
if [ -z "$out" ]; then
  echo "使い方: $0 <出力先 .prom>" >&2
  exit 2
fi
here="$(cd "$(dirname "$0")" && pwd)"

metrics=""
problem_lines=""
seen_ids=""
add() { metrics+="$1"$'\n'; }
add "# HELP kizashi_drift_ok 1 if the deployed state matches (check=config: tree/rulepacks/prometheus, check=build: service image generations)."
add "# TYPE kizashi_drift_ok gauge"
problems_lines=""

# 各道具の中で区切りごとに間を空けさせる（config-drift.sh の pace の注記）。
export DRIFT_PACE_SEC="${DRIFT_PACE_SEC:-6}"

first=1
for check in config build bindmount agentauth; do
  [ "$first" = 1 ] || sleep "$DRIFT_PACE_SEC"
  first=0
  case "$check" in
    config) tool="$here/config-drift.sh" ;;
    build)  tool="$here/service-build-drift.sh" ;;
    bindmount) tool="$here/bind-mount-drift.sh" ;;
    agentauth) tool="$here/agent-rest-auth-drift.sh" ;;
  esac
  output=$(bash "$tool" 2>&1)
  rc=$?
  printf '%s\n' "$output" | sed "s/^/[$check] /"
  ok=0
  [ "$rc" -eq 0 ] && ok=1
  n=$(printf '%s\n' "$output" | grep -cE '^NG|★ずれ' || true)
  # 終了コードが 0 でないのに NG 行が無い（道具が途中で落ちた）は 1 件と数える。
  if [ "$ok" -eq 0 ] && [ "$n" -eq 0 ]; then
    n=1
  fi
  add "kizashi_drift_ok{check=\"$check\"} $ok"
  problems_lines+="kizashi_drift_problems{check=\"$check\"} $n"$'\n'

  # ─── 問題ごとの見分け（`kizashi_drift_problem{check,id}`） ─────────────
  # ★**`ok` と `problems` では「問題が入れ替わった」が出ない。** ラベルが `check`
  # だけなので、同じ check の中で別の問題にすり替わっても値が動かず、Alertmanager
  # から見ると**同じ警報が鳴り続けているだけ**で、新しい通知は出ない。
  #
  # 実測 (2026-12-09): `EDRDeployedStateDrift{check="config"}` は 12-03 00:00Z から
  # firing し続けていた（メール通知も出ていた。累計 261 件・失敗 0）。そこへ:
  #
  #	12-08 12:51Z  別の設定変更が未読込 → NG。ok=0 / problems=1
  #	12-09 01:06Z  #2347 が入る（新しい警報ルールが置かれ、未読込になる）
  #	12-09 01:07Z  NG の**文面の時刻だけ**が差し替わる。ok も problems も警報も動かない
  #
  # つまり**新しく壊れたことを測れていなかった**。NG の行ごとに id を出せば、
  # 入れ替わりは**別の系列が現れる**形になり、新しい通知が出る。
  #
  # id は NG の文面から作る。**時刻・数・SHA を落としてから**ハッシュするので、
  # 「同じ問題で時刻だけ進んだ」は同じ id のままになる（上の 01:07Z がまさにそれ）。
  # 文面が変われば id も変わるが、それは「別の問題」として扱って構わない ——
  # **見落とす側に倒さない。**
  ng=$(printf '%s\n' "$output" | grep -E '^NG|★ずれ' || true)
  if [ "$ok" -eq 0 ] && [ -z "$ng" ]; then
    ng="道具が途中で落ちました"          # 終了コードだけが語る場合も 1 件として出す
  fi
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    id=$(printf '%s' "$line" \
      | sed -E 's/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z?//g; s/[0-9a-f]{7,40}/#/g; s/[0-9]+/#/g; s/[[:space:]]+/ /g' \
      | sha256sum | cut -c1-8)
    case "$seen_ids" in *" $check/$id "*) continue ;; esac   # 同じ文面が 2 行あっても 1 系列
    seen_ids="$seen_ids $check/$id "
    problem_lines+="kizashi_drift_problem{check=\"$check\",id=\"$id\"} 1"$'\n'
    # ★**切り詰めないこと。** `cut -c` は（GNU でも）**バイト単位**で切るので、
    # 日本語の NG 文を 70 で切ると**多バイト文字の途中で切れる**。journald は
    # 不正な UTF-8 の行を `[107B blob data]` と出すので、**行がまるごと読めなく
    # なる**。実測 (2026-12-10、#2393 を検証 EC2 へ入れた直後): id は textfile に
    # 出ているのに、文面を引くための journal の行がこれで消えていた
    # （ランブックは「文面は journal に出ています」と書いている）。
    printf '[%s] 問題の id=%s （%s）\n' "$check" "$id" "$line"
  done <<NGLINES
$ng
NGLINES

  [ "$check" = build ] && build_output="$output"
done

add "# HELP kizashi_drift_problems Number of NG lines the drift check reported."
add "# TYPE kizashi_drift_problems gauge"
metrics+="$problems_lines"

# 1 件も無ければ系列も出ない（それが「問題なし」の形）。
if [ -n "$problem_lines" ]; then
  add "# HELP kizashi_drift_problem 1 per distinct NG line, identified by a hash of its text with timestamps, numbers and SHAs removed."
  add "# TYPE kizashi_drift_problem gauge"
  metrics+="$problem_lines"
fi

# ─── `.env` のタグを照合したか（**照合したことの記録**） ─────────────────
# kizashi_drift_ok{check="build"} は、照合の有無に関わらず 1 になる。
# `.env` の照合は合っていれば何も出さないので、**「照合して合っていた」と
# 「`.env` を見ない旧版が写されたまま動いている」が区別できない**
# （2026-11-19 実測: 検証 EC2 の `[build]` は OK の 1 行だけで、版は
# /usr/local/lib/edr の md5 を取るまで言えなかった）。
#
# reported=0 は「内訳の行が出ていない」= 写された道具が古い、の信号である。
# **ここで系列を出さないと、それが「系列なし」と同じ形になって鳴らせない。**
# サービスごとに出すのは、合計値だと「5 件照合」と「1 件照合 ×5 回」が
# 同じ数字になるため。
env_line=$(printf '%s\n' "${build_output:-}" | grep -E '^集計 env_tag ' | tail -1)
add "# HELP kizashi_drift_env_tag_reported 1 if the build check reported which .env tags it compared against real images."
add "# TYPE kizashi_drift_env_tag_reported gauge"
if [ -z "$env_line" ]; then
  add "kizashi_drift_env_tag_reported 0"
  echo "[envtag] service-build-drift.sh が照合の内訳を出していません。" \
       "写された道具が古い可能性があります（install.sh を流し直してください）"
else
  add "kizashi_drift_env_tag_reported 1"
  add "# HELP kizashi_drift_env_tag_checked 1 if the .env tag for this service was compared against a real image."
  add "# TYPE kizashi_drift_env_tag_checked gauge"
  for kv in $env_line; do
    case "$kv" in
      *=ok|*=missing|*=ahead) add "kizashi_drift_env_tag_checked{service=\"${kv%%=*}\"} 1" ;;
      *=unchecked)            add "kizashi_drift_env_tag_checked{service=\"${kv%%=*}\"} 0" ;;
    esac
  done
fi
# ─── 反映の遅れ（動いている版に入っていない main の server/ の変更の古さ） ─────
# build の検査は 3 サービスが**互いに**揃っているかしか見ないので、3 つ揃って
# 古いままだと何週間たっても鳴らない（2026-11-16、#1932 が api に入らないまま
# だった）。動いている版（イメージのラベル）から見て、main にあって入って
# いない server/ のコミットのうち、いちばん古いものの時刻からの経過を出す。
# 入っていない変更が無ければ 0。版を git で引けない（枝の焼き直し・浅い履歴）
# ときは known=0 にして、遅れの値は出さない（推測で 0 にしない）。
repo="${EDR_REPO:-$HOME/edr-platform}"
now=$(date +%s)
lag_lines=""
known_lines=""
for svc in api ingestion detection; do
  rev=$(docker inspect "kizashi-$svc" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' 2>/dev/null)
  if [ -n "$rev" ] && [ "$rev" != "unknown" ] && git -C "$repo" cat-file -e "${rev}^{commit}" 2>/dev/null \
     && git -C "$repo" merge-base --is-ancestor "$rev" origin/main 2>/dev/null; then
    oldest=$(git -C "$repo" log --reverse --format=%ct "${rev}..origin/main" -- server 2>/dev/null | head -1)
    lag=0
    [ -n "$oldest" ] && lag=$((now - oldest))
    lag_lines+="kizashi_drift_deploy_lag_seconds{service=\"$svc\"} $lag"$'\n'
    known_lines+="kizashi_drift_deploy_lag_known{service=\"$svc\"} 1"$'\n'
    echo "[lag] $svc ${rev:0:9}: main の server/ の変更のうち未反映でいちばん古いもの $((lag / 3600)) 時間前"
  else
    known_lines+="kizashi_drift_deploy_lag_known{service=\"$svc\"} 0"$'\n'
    echo "[lag] $svc: 動いている版（${rev:-ラベル無し}）を main の祖先として引けません。遅れは測っていません"
  fi
done
add "# HELP kizashi_drift_deploy_lag_seconds Age of the oldest main commit under server/ not included in the running service image."
add "# TYPE kizashi_drift_deploy_lag_seconds gauge"
metrics+="$lag_lines"
add "# HELP kizashi_drift_deploy_lag_known 1 if the running image revision could be placed on main's history."
add "# TYPE kizashi_drift_deploy_lag_known gauge"
metrics+="$known_lines"

add "# HELP kizashi_drift_last_run_timestamp_seconds Unix time the drift check last ran."
add "# TYPE kizashi_drift_last_run_timestamp_seconds gauge"
add "kizashi_drift_last_run_timestamp_seconds $(date +%s)"

dir=$(dirname "$out")
tmp=$(mktemp "$dir/.edr_drift.XXXXXX") || { echo "一時ファイルを作れません: $dir" >&2; exit 1; }
printf '%s' "$metrics" >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$out"
