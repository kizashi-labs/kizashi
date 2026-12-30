#!/usr/bin/env bash
# service-build-drift.sh — api / ingestion / detection / updater / frontend が同じ世代で動いているかを突き合わせる。
#
# 使い方（検証サーバなど、コンテナを動かしているホストで）:
#   scripts/service-build-drift.sh                 # 揃っているか
#   scripts/service-build-drift.sh --expect <sha>  # 全部 <sha> か（前方一致、7 文字以上）
#
# 終了コード: 0 = 揃っている / 1 = ずれている・読めない / 2 = 使い方の誤り
#
# なぜ要るか（2026-10-26 実測）: 反映を 4 回続けて api だけ作り直し、ingestion は
# 4 日・detection は 11 日前の世代のまま動いていた。#1615（取り込みの image_path・
# ビーコンの SSM 除外）は ingestion と detection が持つ修正で、端末へ配った後も効いて
# いなかった。どのサービスも healthy で、ログにも何も出ない。
#
# updater を 2026-11-18 に足した。**他の全サービスを入れ替える側**なのに、この道具の
# 対象から外れていた。#1986 でイメージのラベルは入ったが、**それを突き合わせる所が
# 無かった** —— ラベルが在ることと、世代が揃っていることは別である。
# 実測 (2026-11-18、検証 EC2): updater は local-185e2bcc、他の 3 つは local-baed88f5 で
# 世代が違っていたが、この道具は OK を出していた。
# updater は自動更新を入れた構成にしか居ないので、居なければ 1 行出して照合から外す。
# ★**黙って飛ばさないこと** —— 見ていない対象が無言で消えるのが、この道具が
# 塞いでいる穴そのものである。
#
# ★**稼働中のコンテナ同士を比べても、`.env` が先に進んだ状態は見えない。**
# 実測 (2026-11-18、18 分間): 焼きが SSM の待ち時間（既定 300 秒）で落ち、`.env` の
# 4 つのタグだけが local-075daaaf へ進み、イメージは updater の分しか無く、
# コンテナは 4 つとも前の世代（local-baed88f5）で健全に回り続けていた。
# この道具は稼働中の 4 つを突き合わせるので `OK` を出し、config-drift.sh は
# `.env` を見ない。**誰かが `up -d api` を打てば api は起動できなかった。**
# そこで、`.env` が指すタグのイメージが実在し、かつ動いている物と一致するかも見る。
#
# 世代はイメージのラベル org.opencontainers.image.revision で読む（server/Dockerfile が
# 3 サービス、deploy/docker/updater.Dockerfile が updater を焼く）。**タグは付け替えられるので証拠にならない。** ラベルの無い古い
# イメージだけ、タグの local-<sha> から推定し、推定であることを表示する。
set -u

EXPECT=""
case "${1:-}" in
  "") ;;
  --expect)
    EXPECT="${2:-}"
    if [ ${#EXPECT} -lt 7 ]; then
      echo "--expect には 7 文字以上の SHA を渡してください" >&2
      exit 2
    fi
    ;;
  -h|--help)
    sed -n '2,26p' "$0"
    exit 0
    ;;
  *)
    echo "不明な引数: $1（--help を参照）" >&2
    exit 2
    ;;
esac

REQUIRED="kizashi-api kizashi-ingestion kizashi-detection"
# ★**frontend を 2026-11-20 に足した。** それまで世代の照合は 4 サービスだけで、
# frontend は `.env` のタグとの照合（下の env_tag）にしか出ていなかった。
# **「.env が指すタグで動いている」と「そのタグの中身がどの世代か」は別**で、
# 後者を誰も見ていなかった。実測 (2026-11-20、検証 EC2): 5 サービスを同じ
# コミットで焼いたのに、frontend だけ `revision` ラベルが無く、この道具の
# 世代の行にも出なかった（#1986 で updater に入れたときの漏れ）。
#
# 同じ回に frontend/Dockerfile と compose にラベルを入れた。**両方入れないと
# 「ラベルは在るが突き合わせる所が無い」**になる —— updater で起きた形。
OPTIONAL="kizashi-updater edr-frontend"

SERVICES="$REQUIRED"
for c in $OPTIONAL; do
  if docker inspect "$c" >/dev/null 2>&1; then
    SERVICES="$SERVICES $c"
  else
    echo "--  $c: 配備されていません（自動更新を入れていない構成）。世代の照合から外します"
  fi
done
status=0
first=""
drift=0
unexpected=0

for c in $SERVICES; do
  image=$(docker inspect "$c" --format '{{.Config.Image}}' 2>/dev/null) || {
    echo "NG  $c: コンテナを読めません（動いていない？）"
    status=1
    continue
  }
  rev=$(docker inspect "$c" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' 2>/dev/null)
  how="ラベル"
  if [ -z "$rev" ] || [ "$rev" = "unknown" ] || [ "$rev" = "<no value>" ]; then
    tag=${image##*:}
    case "$tag" in
      local-*) rev=${tag#local-}; how="タグから推定"; guessed=$((${guessed:-0} + 1)) ;;
      *) rev="?"; how="不明" ;;
    esac
  fi
  started=$(docker inspect "$c" --format '{{.State.StartedAt}}' 2>/dev/null | cut -c1-19)
  printf '%-22s %-14s %-12s 起動 %s  (%s)\n' "$c" "${rev:0:12}" "($how)" "$started" "$image"

  if [ "$rev" = "?" ]; then
    status=1
    continue
  fi
  short=${rev:0:7}
  if [ -z "$first" ]; then
    first=$short
  elif [ "$short" != "$first" ]; then
    status=1
    drift=1
  fi
  if [ -n "$EXPECT" ] && [ "${rev:0:${#EXPECT}}" != "$EXPECT" ] && [ "${EXPECT:0:${#rev}}" != "$rev" ]; then
    status=1
    unexpected=1
  fi
done


# ─── .env の指すタグが実体を持つか ───────────────────────────
# 稼働中の世代（上）とは別の問いである。上は「いま動いている物が揃っているか」、
# ここは「次に `up -d` したら何が起きるか」。
#
# ★**読めないときに黙らないこと。** .env を読めないまま OK を出すと、
# 「照合した」と「照合できなかった」の区別が付かない（この道具の冒頭の
# 「タグからの推定です」と同じ戒め）。
ENV_FILE="${EDR_ENV_FILE:-${EDR_REPO:-$HOME/edr-platform}/.env}"
env_unchecked=0
env_missing=0
env_ahead=0

# ★**照合したことを、合っていたときも出力に残す。**
#
# 合っていれば 1 行も出さない作りだと、出力からは次の 2 つが区別できない:
#
#   (a) この版が照合して、合っていた
#   (b) **`.env` を見ない旧版が写されたまま動いている**（install.sh の流し忘れ）
#
# 実測 (2026-11-19): 検証 EC2 で #1993 の版が走った後の `[build]` の出力は
# `OK  4 サービスとも同じ世代です（ラベルで確認）` の 1 行だけだった。(a) と
# 言えたのは、別に `/usr/local/lib/edr/` の md5 を origin/main と突き合わせた
# からで、**出力から言えたのではない**。この道具を直した側も、効いていることを
# 使い捨ての `.env` を食わせて確かめていた —— どちらも出力の外に証拠を探した。
#
# この道具自身が「道具が古いまま写されている」型の失敗を塞ぐためにあるので、
# **自分がその型で読めなくなるのは目的に反する。**
#
# 内訳は 1 行にまとめて出す（textfile 側がサービスごとの系列にする）。
# 合計値にしないのは、「5 件照合」と「1 件照合 ×5 回」が同じ数字になるため。
ENV_PAIRS="API:kizashi-api INGEST:kizashi-ingestion DETECT:kizashi-detection
           UPDATER:kizashi-updater FRONTEND:edr-frontend"
env_total=0
env_unchecked_n=0
env_states=""
env_state() { # <コンテナ名> <ok|missing|ahead|unchecked>
  env_total=$((env_total + 1))
  [ "$2" = "unchecked" ] && env_unchecked_n=$((env_unchecked_n + 1))
  env_states="$env_states ${1#*-}=$2"
}

# read_env_tag は .env の値を compose と updater と**同じように**読む。
#
# ★引用符と空白と CR を落とすこと。`API_IMAGE_TAG="local-abcdef12"` は
# この repo で実際に使える形で（server/internal/updater/image_tags.go が
# `strings.Trim(..., "\"'")` で同じ扱いをし、image_tags_test.go が固定している）、
# 引用符を残すと `repo:"local-abcdef12"` を探して**実体が無いと誤報する**。
read_env_tag() {
  v=$(grep -E "^[ 	]*$1[ 	]*=" "$ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2-)
  v=${v%$'\r'}
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  case $v in
    '"'*'"') v=${v#'"'}; v=${v%'"'} ;;
    "'"*"'") v=${v#"'"}; v=${v%"'"} ;;
  esac
  printf '%s' "$v"
}

if [ ! -r "$ENV_FILE" ]; then
  echo "--  $ENV_FILE を読めません。タグと実体の照合はしていません（EDR_ENV_FILE で指定できます）"
  env_unchecked=1
  # ★**1 件も照合できなかったときも内訳を出す。** ここで黙ると、
  # 「全部 unchecked」と「この版ではない」が textfile 側で同じ（系列なし）に
  # なる。「系列が無いことは健全ではない」の形。
  for pair in $ENV_PAIRS; do
    env_state "${pair#*:}" unchecked
  done
else
  # ★**コンテナ名を推測しないこと。** 名前は docker-compose.yml の
  # `container_name:` が決める。frontend は **edr-frontend** で、
  # `kizashi-` の接頭辞ではない（監視系も edr-*）。最初に書いたこの行は
  # `kizashi-frontend` で、実機では**毎回「照合できません」を出す**
  # だけだった（2026-11-18、検証 EC2 で実測）。永久に出る注意書きは、
  # 読む人を注意書きそのものに慣れさせるので、測れていないより悪い。
  # envcheck の検査が、ここの名前が compose に実在するかを見ている。
  for pair in $ENV_PAIRS; do
    prefix=${pair%%:*}
    c=${pair#*:}

    # ★**compose と同じ落ち方をすること。** compose は
    # `${API_IMAGE_TAG:-${IMAGE_TAG:-latest}}` なので、.env が共通の IMAGE_TAG
    # だけを置いている構成（.env.example がその形を載せている）では
    # サービスごとの変数が空になる。そこで黙って continue すると、
    # **共通タグが実体の無い世代を指していても照合せずに OK を出す。**
    tag=$(read_env_tag "${prefix}_IMAGE_TAG")
    [ -z "$tag" ] && tag=$(read_env_tag IMAGE_TAG)
    if [ -z "$tag" ]; then
      # どちらも無い。compose の最後の既定は latest だが、ここで latest を
      # 決め打ちすると「.env が何も言っていない」ことを隠すので、
      # 照合していないと言う（黙らない）。
      echo "--  $c: .env に ${prefix}_IMAGE_TAG も IMAGE_TAG も無く、タグを決められません"
      env_unchecked=1
      env_state "$c" unchecked
      continue
    fi

    running_ref=$(docker inspect "$c" --format '{{.Config.Image}}' 2>/dev/null) || {
      echo "--  $c: 動いていないので、${prefix}_IMAGE_TAG=$tag の実体は照合できません"
      env_unchecked=1
      env_state "$c" unchecked
      continue
    }
    running_id=$(docker inspect "$c" --format '{{.Image}}' 2>/dev/null)
    target="${running_ref%:*}:$tag"

    # ★**参照の文字列ではなくイメージ ID を比べること**（deploy/scripts/
    # check-image-drift.sh と同じ）。同じタグで焼き直すと、文字列は一致した
    # ままで**中身が変わる** —— 次の up -d で入れ替わるのに OK に見える。
    # 逆に、別のタグが同じイメージを指しているだけなら入れ替わらないので、
    # 文字列で比べると誤報になる。
    target_id=$(docker image inspect "$target" --format '{{.Id}}' 2>/dev/null)
    if [ -z "$target_id" ]; then
      echo "NG  .env の ${prefix}_IMAGE_TAG=$tag は実体がありません（$target）。"
      echo "    次に up -d すると $c は起動できません。焼いてから .env を書き換えること"
      status=1
      env_missing=1
      env_state "$c" missing
    elif [ -n "$running_id" ] && [ "$target_id" != "$running_id" ]; then
      echo "NG  .env の ${prefix}_IMAGE_TAG=$tag（${target_id:7:12}）は、"
      echo "    動いている物（$running_ref / ${running_id:7:12}）と中身が違います。"
      echo "    入れ替えが途中です。up -d していないか、.env を先に書き換えた"
      status=1
      env_ahead=1
      env_state "$c" ahead
    else
      env_state "$c" ok
    fi
  done
fi

# ★**この行は判定に関わらず毎回出す。** 読むのは人と textfile の両方。
# 形を変えるときは drift-textfile.sh の取り出しと
# server/internal/envcheck/env_tag_image_exists_test.go を一緒に直すこと。
echo "集計 env_tag checked=$((env_total - env_unchecked_n))/$env_total$env_states"

n=$(echo $SERVICES | wc -w | tr -d " ")
if [ $status -eq 0 ]; then
  if [ "${guessed:-0}" -gt 0 ]; then
    # ★**タグから推定した世代は証拠にならない。** OK の 1 行だけを読む人に、
    # 「ラベルで確かめた」と「タグが同じだった」の区別が付くようにする。
    # タグは付け替えられるので、同じタグの別の中身でもここは揃って見える
    # （この道具の冒頭の注記がまさにそれを戒めている）。
    #
    # ラベルが空になるのは、GIT_COMMIT を渡さずに焼いたとき
    # （compose は `GIT_COMMIT: ${GIT_COMMIT:-unknown}` を渡すが、手で
    # `docker compose build` すると環境変数が無く unknown になる）。
    # 実測 (2026-11-17、検証 EC2): 3 サービスとも revision=unknown で、
    # この道具は「タグから推定」のまま OK を出していた。
    echo "OK  $n サービスとも同じ世代です${EXPECT:+（$EXPECT）}"
    echo "    ただし $guessed 件はタグからの推定です（ラベルが無い）。タグは付け替えられるので"
    echo "    世代の証拠にはなりません。焼くときに GIT_COMMIT を渡すとラベルが入ります:"
    echo "      export GIT_COMMIT=\$(git rev-parse HEAD) && docker compose build api ingestion detection updater frontend"
  else
    echo "OK  $n サービスとも同じ世代です${EXPECT:+（$EXPECT）}（ラベルで確認）"
  fi
  # ★**合っていたことも 1 行で言う。** 数は**照合できた件数**であって、
  # 対象の件数ではない（5 件中 1 つが `--` だったときに「5 件とも」と出すと、
  # 見ていない 1 つが隠れる）。下の注意書きと数が食い違わないよう、同じ
  # env_unchecked_n から出している。
  echo "    .env のタグと実体の照合: $((env_total - env_unchecked_n))/$env_total 件で一致を確かめました"
  if [ "$env_unchecked" -eq 1 ]; then
    # ★ここを黙らせないこと。.env を照合できていないのに OK の 1 行だけ読むと、
    # 「次に up -d したら何が起きるか」は分かっていないのに分かった気になる。
    echo "    ただし .env のタグと実体の照合は一部できていません（上の -- の行）"
  fi
else
  if [ $drift -eq 1 ]; then
    echo "NG  世代がずれています。ingestion・detection・updater・frontend の修正は api を作り直しても届きません。"
    echo "    同じ SHA で $n つとも焼いて入れ替えてください（docker compose build api ingestion detection updater frontend）。"
  fi
  if [ $unexpected -eq 1 ]; then
    echo "NG  期待した世代（$EXPECT）でないサービスがあります。"
  fi
  if [ $env_missing -eq 1 ] || [ $env_ahead -eq 1 ]; then
    echo "NG  .env が指すタグと実体が合っていません（上の NG の行）。"
    echo "    稼働中のコンテナは揃って見えても、次に up -d した瞬間に変わります。"
    echo "    焼く → 焼けたのを確かめる → .env を書き換える → up -d の順にすること。"
  fi
  # ★この行を出す条件に .env の 2 つを入れること。入れないと、.env が原因の NG に
  # 「世代を読めない」と**誤った説明**が付く（読む人を別の調査へ送る）。
  if [ $drift -eq 0 ] && [ $unexpected -eq 0 ] && [ $env_missing -eq 0 ] && [ $env_ahead -eq 0 ]; then
    echo "NG  世代を読めないサービスがあります。"
  fi
fi
exit $status
