#!/usr/bin/env bash
# agent-build-remote.sh <instance-id> <version> [chunk-chars]
#
# 手元の作業ツリーの agent を**検証 Windows 端末の上で建てる**。できた
# `edr-agent.exe` は端末の `C:\edr-etwcost\built\` に置くだけで、**入れ替えはしない**
# （入れ替えは `scripts/agent-swap-remote.ps1`）。
#
#   scripts/agent-build-remote.sh i-0123456789abcdef2 1.4.39-rc.filenamekw
#
# ## なぜ建てるのか —— 完成した .exe を送らない理由
#
# agent の実体は 16MB で、**SSM の 1 要求には収まらない**。分割して送ると、途中で
# 失敗したときに「半分だけ置かれた実行ファイル」が残る —— 出どころ不明の実行
# ファイルが端末に届いた事件は実際に起きている（#1249）。
#
# **原文を分割するのは安全である。** 途中で切れた tar.gz は展開に失敗するだけで、
# しかも展開の前に sha256 を照合するので、**不完全なものが実行ファイルになる経路が
# 無い**。端末には Go が入っており（1.26.5。`go.mod` の `go 1.27.3` は
# GOTOOLCHAIN が自分で落としてくる。実測済み）、proxy.golang.org にも届く。
#
# ## 送るのは原文そのまま
#
# tar.gz の base64 で、リポジトリの `.go` を 1 文字も変えずに入れる（日本語の
# コメントも含む。PowerShell の原文は ASCII でなければならないが、その中の
# base64 の塊に文字集合の制約は無い）。だから端末で建つのは「写し」ではなく
# **いまの作業ツリーのコードそのもの**である。
#
# **刈り込むのは、Windows の `go build` が読まないものだけ**: 試験・testdata・
# `agent/driver`（WDK の C）・`agent/ebpf`（clang の C と 560KB の `.o`。linux 用）・
# `agent/deploy`・`agent/scripts`・`cmd/` の QA ハーネス。**刈ったうえで手元で
# `GOOS=windows go build ./cmd/agent` が通ることを確かめてから送る** ——
# 刈りすぎは端末のビルド失敗として出るが、往復 1 回を無駄にする。
#
# ## 置き場所は監視ルートの外
#
# agent の監視ルートは既定で System32 / SysWOW64 / ProgramData / C:\Users / C:\Temp。
# **`C:\ProgramData` も `C:\Temp` も入っている**ので、そこで建てると Go のビルドが
# agent の棚を叩く。GOPATH と GOCACHE ごと `C:\edr-etwcost` に逃がす
# （端末の既定の GOCACHE は `C:\Windows\system32\config\systemprofile\...` ＝
# System32 の下＝**監視ルートの中**である）。
set -euo pipefail

iid="${1:-}"
version="${2:-}"
# ★**焼く対象はコミットで名指しできること。** 作業ツリーを焼くと、あとから
# 「それは main のどの版か」を言えない。慣例上 `local-<main の短縮 SHA>` は
# 「main のそのコミット」を意味するので、**枝の中身をその名前で焼くと main と
# 区別が付かなくなる**（CLAUDE.md の実測、#1229）。`rev` を渡せばその木を焼き、
# 省略すれば作業ツリーを焼く（後者は「まだコミットしていないものを試す」用）。
rev="${4:-}"
# ★**1 回の上限は実測で 97KB（パラメータ＋ドキュメント）。** 超えると
# `MaxDocumentSizeExceeded` で断られる（2026-11-08 実測）。`ssm-run-ps.sh` は
# スクリプトを base64 にして送るので、原文は 97KB × 3/4 より小さくなければ
# ならない。55,000 文字の塊なら原文 55KB 強・base64 74KB 前後で収まる。
chunk="${3:-55000}"
if [[ -z "$iid" || -z "$version" ]]; then
  echo "usage: $0 <instance-id> <version> [chunk-chars]" >&2
  exit 2
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

cd "$here"

# ---- 刈り込んだ木を作る ----------------------------------------------------
if [[ -n "$rev" ]]; then
  revsha="$(git rev-parse --verify "$rev")"
  echo "焼く対象: $rev = $revsha"
  lister() { git ls-tree -r --name-only "$revsha" -- agent proto; }
  populate() { git archive "$revsha" -- agent proto | (cd "$stage/tree" && tar -xf -); }
else
  # ASCII only: this label is interpolated into the generated build.ps1, and
  # that file must be pure ASCII (the AWS CLI decodes the paramfile as cp932).
  # A Japanese label here rejected every working-tree build -- and only after
  # all the chunks had been uploaded, because the guard ran at the end.
  revsha="(working-tree)"
  echo "焼く対象: 作業ツリー（コミットで名指しできません）"
  lister() { git ls-files agent proto; }
  populate() { tar -cf - -T "$stage/files.txt" | (cd "$stage/tree" && tar -xf -); }
fi

lister \
  | grep -v '_test\.go$' \
  | grep -v '/testdata/' \
  | grep -v '^agent/driver/' \
  | grep -v '^agent/ebpf/' \
  | grep -v '^agent/deploy/' \
  | grep -v '^agent/scripts/' \
  | grep -v '\.o$' \
  | grep -vE '^agent/cmd/(fleet-sim|attack-scorer|etw-verify|etw-cost|prevention-poc|ruleverify|scorecard-trend|wincred-poc|wininject-poc|winprev-poc|wintamper-poc)/' \
  > "$stage/files.txt"
mkdir -p "$stage/tree"
populate
# `git archive` は木を丸ごと出すので、刈り込みはここで効かせる（残すのは
# files.txt にある分だけ）。**刈ったうえで手元で建つことを下で確かめる**ので、
# 刈りすぎは端末へ送る前に分かる。
(cd "$stage/tree" && find . -type f | sed 's|^\./||' | sort > "$stage/have.txt")
sort "$stage/files.txt" > "$stage/want.txt"
comm -23 "$stage/have.txt" "$stage/want.txt" | while IFS= read -r extra; do
  rm -f "$stage/tree/$extra"
done
find "$stage/tree" -type d -empty -delete

# ★**刈ったものが建つことを手元で確かめる。** 刈りすぎを端末の往復で見つけない。
if ! (cd "$stage/tree/agent" && GOOS=windows GOARCH=amd64 go build -o "$stage/probe.exe" ./cmd/agent); then
  echo "刈り込んだ木が手元で建ちません。除外した一覧を見直すこと" >&2
  exit 1
fi
echo "手元の確認ビルド: ok ($(wc -c < "$stage/probe.exe" | tr -d ' ') バイト)"

(cd "$stage/tree" && tar --sort=name --mtime='2026-01-01 00:00:00Z' --owner=0 --group=0 \
   --numeric-owner -czf "$stage/src.tgz" .)
sha="$(sha256sum "$stage/src.tgz" | cut -d' ' -f1)"
base64 -w0 "$stage/src.tgz" > "$stage/src.b64"
total="$(wc -c < "$stage/src.b64" | tr -d ' ')"
nchunks=$(( (total + chunk - 1) / chunk ))
echo "原文 $(wc -l < "$stage/files.txt" | tr -d ' ') ファイル / tar.gz $(wc -c < "$stage/src.tgz" | tr -d ' ') バイト / base64 ${total} 文字 → ${nchunks} 回"

split -b "$chunk" -d -a 3 "$stage/src.b64" "$stage/part."

# ★**送信の失敗を飲まないこと。** `send ... | tail -2` と書くと終了コードは
# `tail` のものになり、**1 片も届いていないのに次の片へ進む** ——
# `MaxDocumentSizeExceeded` で実際にそうなった（2026-11-08）。出力はファイルに
# 採って、終了コードは `send` 自身のものを見る。
send() { # send <local.ps1> <timeout> <label>
  local out rc=0
  out="$stage/send.out"
  SSM_COMMENT="agent-build-remote $3" PYTHONIOENCODING=utf-8 \
    "$here/deploy/scripts/ssm-run-ps.sh" "$iid" "$1" "$2" > "$out" 2>&1 || rc=$?
  tail -4 "$out"
  if [[ $rc -ne 0 ]]; then
    echo "送信が失敗しました（$3、終了コード $rc）。ここで止めます" >&2
    return "$rc"
  fi
}

# ---- 展開して建てる -------------------------------------------------------
make_build_ps1() {
{
cat <<'HEAD'
# agent-build-remote: decode, verify, extract, build (generated)
$ErrorActionPreference = 'Continue'
$Root = 'C:\edr-etwcost'
$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $t = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)))
}
Say ("agent-build-remote host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
HEAD
printf 'Say ("want_sha256=%s")\n' "$sha"
printf '$WantSha = %s\n' "'$sha'"
printf 'Say ("want_b64_chars=%s")\n' "$total"
printf '$WantChars = %s\n' "$total"
printf '$Version = %s\n' "'$version'"
printf 'Say ("source_rev=%s")\n' "$revsha"
printf '$SourceRev = %s\n' "'$revsha'"
cat <<'TAIL'
try {
  $b64 = Join-Path $Root 'agentsrc.b64'
  $gotChars = (Get-Item -LiteralPath $b64).Length
  Say ("b64 chars = {0} (want {1})" -f $gotChars, $WantChars)
  # * A length mismatch means the chunks on the box are not this run's.
  # Stopping a chunked send locally does NOT stop the SSM command already in
  # flight, so a restarted send can be APPENDED to by a late chunk of the
  # previous one. The sha256 below catches it either way, but saying "length
  # mismatch" first turns a cryptic base64 error into the real diagnosis
  # (measured 2026-11-09: 1,059,828 chars where 937,164 were expected).
  if ($gotChars -ne $WantChars) {
    throw ("b64 length mismatch: got {0}, want {1}. The chunks on this box are not from this run (a stopped send can still land a chunk). Re-send." -f $gotChars, $WantChars)
  }
  $tgz = Join-Path $Root 'agentsrc.tgz'
  [IO.File]::WriteAllBytes($tgz, [Convert]::FromBase64String((Get-Content -LiteralPath $b64 -Raw)))
  $got = (Get-FileHash -LiteralPath $tgz -Algorithm SHA256).Hash.ToLower()
  Say ("tgz bytes={0} sha256={1} match={2}" -f (Get-Item -LiteralPath $tgz).Length, $got, ($got -eq $WantSha))
  # Verify BEFORE extracting: extracting a truncated blob loses which stage
  # broke, and this is the branch that closes the path from an incomplete
  # download to an executable file.
  if ($got -ne $WantSha) { throw "sha256 mismatch: the chunks did not reassemble" }

  $src = Join-Path $Root 'agentsrc'
  Remove-Item -LiteralPath $src -Recurse -Force -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Path $src -Force | Out-Null
  & tar.exe -xzf $tgz -C $src 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "tar -xzf failed ($LASTEXITCODE)" }
  Say ("extracted {0} files" -f (Get-ChildItem -LiteralPath $src -Recurse -File | Measure-Object).Count)

  # Keep the Go toolchain out of the watched roots (see the sender's header).
  $env:GOPATH = Join-Path $Root 'gopath'
  $env:GOCACHE = Join-Path $Root 'gocache'
  $env:GOMODCACHE = Join-Path $env:GOPATH 'pkg\mod'
  $env:GOFLAGS = '-mod=mod'
  New-Item -ItemType Directory -Path $env:GOPATH, $env:GOCACHE -Force | Out-Null

  $outDir = Join-Path $Root 'built'
  New-Item -ItemType Directory -Path $outDir -Force | Out-Null
  $exe = Join-Path $outDir 'edr-agent.exe'
  # * Clear the previous artifact BEFORE building. Otherwise a failed build
  # leaves an exe from an earlier, different run sitting here, and the swap
  # script would take it as "the build" -- an executable nobody asked for on an
  # endpoint is the #1249 shape.
  Remove-Item -LiteralPath $exe, (Join-Path $outDir 'build-info.txt') -Force -ErrorAction SilentlyContinue
  Push-Location (Join-Path $src 'agent')
  $t0 = Get-Date
  # Same ldflags shape the release build uses, so `go version -m` reads the same
  # way on the endpoint (that is how the running version is confirmed; the DB's
  # agent_version is not evidence).
  $bo = & go.exe build -ldflags="-s -w -X main.version=$Version" -o $exe ./cmd/agent 2>&1
  $rc = $LASTEXITCODE
  Pop-Location
  Say ("go build exit={0} took={1:N0}s version={2}" -f $rc, ((Get-Date) - $t0).TotalSeconds, $Version)
  foreach ($l in @($bo | Where-Object { "$_" -match '\S' } | Select-Object -First 25)) {
    Say ("  build: " + "$l".Trim())
  }
  if ($rc -ne 0 -or -not (Test-Path -LiteralPath $exe)) { throw "go build did not produce $exe" }
  Say ("built {0} ({1} bytes)" -f $exe, (Get-Item -LiteralPath $exe).Length)
  $builtSha = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLower()
  Say ("built_sha256={0}" -f $builtSha)
  # Record what this artifact IS, next to it, so the swap script can refuse an
  # exe that is not the one this run produced.
  Set-Content -LiteralPath (Join-Path $outDir 'build-info.txt') -Encoding ASCII -Value @(
    ("sha256=" + $builtSha),
    ("version=" + $Version),
    ("source_rev=" + $SourceRev),
    ("built_utc=" + (Get-Date).ToUniversalTime().ToString('o'))
  )
  foreach ($l in (& go.exe version -m $exe 2>&1)) {
    $t = "$l".Trim()
    if ($t -match 'main\.version|^go1\.|^mod\s') { Say ("  buildinfo: " + $t) }
  }
  # The source and the b64 are large; the exe is what the swap needs.
  Remove-Item -LiteralPath $tgz, $b64 -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $src -Recurse -Force -ErrorAction SilentlyContinue
  Say "cleaned up the source and the b64 (the exe stays in built\\)"
  $Failed = $false
} catch {
  Say ("[!] failed: {0}" -f $_.Exception.Message)
  $Failed = $true
  # * Nothing usable must survive a failed build. Leaving the exe here lets a
  # later agent-swap-in.ps1 install an artifact this run did not produce.
  Remove-Item -LiteralPath (Join-Path $Root 'built\edr-agent.exe'), `
              (Join-Path $Root 'built\build-info.txt') -Force -ErrorAction SilentlyContinue
  Say "removed built\edr-agent.exe and build-info.txt so a failed build cannot be swapped in"
}
Emit
# * Exit nonzero on failure. ssm-run-ps.sh propagates the endpoint's exit code,
# so falling through to exit 0 made send() report success for a build that
# never produced anything (review of PR 1802).
if ($Failed) { exit 1 }
exit 0
TAIL
} > "$stage/build.ps1"
}

# ---- 送る前に build.ps1 を作って検査する ----------------------------------
# ★**生成物の検査は、送る前に済ませる。** 以前はこれを最後に置いていたので、
# 非 ASCII が 1 文字でも混ざると **18 片を送り終えた後に**止まった（レビューの
# 指摘）。作るのは下の `make_build_ps1` で、送るのは全部の片が届いた後。
make_build_ps1
if LC_ALL=C tr -d '\11\12\15\40-\176' < "$stage/build.ps1" | grep -q .; then
  echo "生成した build.ps1 に非 ASCII が入っています（1 片も送っていません）" >&2
  LC_ALL=C grep -n "[^ -~	]" "$stage/build.ps1" | head -5 >&2
  exit 1
fi
echo "build.ps1 を用意しました（$(wc -c < "$stage/build.ps1" | tr -d ' ') バイト、ASCII のみ）"

# DRY_RUN=1 は、ここまで（刈り込み・手元ビルド・生成物の ASCII 検査）で止める。
# **これが無いと「作業ツリーの呼び方が通るか」を確かめるのに端末へ送るしかない。**
# レビューで出た不具合（既定の 2 引数の呼び方が ASCII 検査で必ず落ちる）は、
# まさにここで止めて見られる類のものだった。
if [[ "${DRY_RUN:-0}" == "1" ]]; then
  echo "DRY_RUN=1: 送信せずに終わります（焼く対象 $revsha）"
  exit 0
fi

# ---- 1 片ずつ送る ---------------------------------------------------------
# SKIP_CHUNKS=1 でビルドだけ流せる（前回の送信が全部届いていて、生成側の
# スクリプトだけを直したときのため。sha256 の照合が「届いた塊が正しいか」を
# 見るので、送り直さずに済むことは端末側で確かめられる）。
i=0
if [[ "${SKIP_CHUNKS:-0}" == "1" ]]; then
  echo "SKIP_CHUNKS=1: ${nchunks} 片の送信を飛ばし、端末にある b64 をそのまま使います"
else
cum=0
for part in "$stage"/part.*; do
  i=$((i + 1))
  cum=$((cum + $(wc -c < "$part" | tr -d ' ')))
  # 1 片目だけ truncate する。**途中から送り直したときに前回の残りと混ざらない**
  # ようにするため。
  if [[ $i -eq 1 ]]; then mode='Set-Content'; else mode='Add-Content'; fi
  {
    echo "# agent-build-remote chunk $i/$nchunks (generated; do not edit on the box)"
    echo '$ErrorActionPreference = '"'"'Stop'"'"
    echo '$Root = '"'"'C:\edr-etwcost'"'"
    echo 'New-Item -ItemType Directory -Path $Root -Force | Out-Null'
    echo '$b64 = Join-Path $Root '"'"'agentsrc.b64'"'"
    printf '%s -LiteralPath $b64 -Value %s -Encoding ASCII -NoNewline\n' "$mode" "'$(cat "$part")'"
    # ★**片ごとに累積の長さを確かめる。** 終盤の sha256 でも捕まるが、
    # そこまで行くと「どの片で壊れたか」が分からない。実測で 2 回踏んだ:
    #   - 止めた送信の片が端末側で遅れて着き、新しい送信に**追記された**
    #     （1,059,828 文字。想定は 937,164）
    #   - 生成側が壊れて `mode` が毎回 Set-Content になり、**毎回切り詰めた**
    #     （最後の片の 2,152 文字だけが残った）
    # どちらも、この 1 行があればその片で止まる。
    printf 'if ((Get-Item -LiteralPath $b64).Length -ne %s) {\n' "$cum"
    printf '  throw ("chunk %s/%s: length is " + (Get-Item -LiteralPath $b64).Length + ", want %s. The file on this box is not this run" + [char]39 + "s. Re-send from chunk 1.")\n' "$i" "$nchunks" "$cum"
    echo '}'
    echo 'Write-Output ("CHUNK ok len=" + (Get-Item -LiteralPath $b64).Length)'
  } > "$stage/chunk.ps1"
  echo "--- chunk $i/$nchunks ($(wc -c < "$part" | tr -d ' ') 文字、ps1 $(wc -c < "$stage/chunk.ps1" | tr -d ' ') バイト) ---"
  send "$stage/chunk.ps1" 300 "chunk $i/$nchunks"
done
fi

echo "--- 展開してビルド ---"
send "$stage/build.ps1" 900 "build $version"
