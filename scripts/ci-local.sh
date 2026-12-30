#!/usr/bin/env bash
# =============================================================================
# ci.yml 相当をローカルで回す
# =============================================================================
#
# **なぜ要るか。** GitHub Actions がリポジトリ全体で止まることがある
# (実績: 2026-09-16 17:14 〜 09-23 13:38 と 09-23 21:20 〜 09-30 23:20 の 2 回。
# ジョブがランナーに割り当たる前に落ち、課金 0ms / 数秒で failure になる。
# **2026-10-01 01:08 UTC までに復旧済み**)。止まっている間は、
#
#   - CI のゲートが 1 つも回らない
#   - FP ソークの定点観測も Heartbeat も動かない
#   - **PR は赤く見えるが、それは「落ちた」ではなく「測っていない」**
#
# という状態が続く。この repo はゲートに強く依存しているので、代わりに手元で
# 回せるものをここに集める。
#
# **引き受けている範囲は ci.yml から導出して検査している** —— 下の RUNS / SKIPS が
# ci.yml のステップと一致していることを scripts/ci_local_covers_ci.py が確かめ、
# 一致しなければこのスクリプトは走り出す前に止まる。CI にステップが増えたのに
# ここが古いままになると、**回っていない検査が緑に見える**ためである。
#
# 使い方:
#   scripts/ci-local.sh              # 全部
#   scripts/ci-local.sh --fast       # 遅いもの(カバレッジ/ビルド/SDK)を飛ばす
#   scripts/ci-local.sh server       # server / agent / frontend / scripts / rules
#
# 終了コード: 1 つでも落ちたら 1。最後に必ず一覧を出す（途中で止めない）。
# =============================================================================
set -uo pipefail

# python の出力符号化を固定する。
#
# **この repo の検査は結果を日本語で表示する。** Windows の既定コンソールは
# cp932 なので、`print` が UnicodeEncodeError で落ちる —— **検査自体は通って
# いるのに exit 1 になる。** 実測 (2026-09-25、main 単体):
#
#	                              既定    PYTHONIOENCODING=utf-8
#	check_env_example.py          1       0    ← 表示で落ちていただけ
#	check_prometheus_rules.py     1       0    ← 同上
#	mutate_test.py                1       1    ← 本物
#	sync_guard_test.py            1       1    ← 本物
#
# **符号化の事故は本物の赤と同じ顔で出る。** CI (ubuntu) では起きないので、
# 手元だけで偽の赤が 2 件増えていた。
export PYTHONIOENCODING=utf-8

# **PYTHONIOENCODING だけでは足りない。**
#
# あれは起動時の sys.stdout/stderr にしか効かない。検査が自分で
# ストリームを作り直すと、Windows の既定 (cp932) に戻る:
#
#	sync_guard_test.py:433   sys.stdout = open(os.devnull, 'w')
#	                         ← encoding 未指定。捨て先なのに print が落ちる
#
# 同じ型は他にもある（実測 2026-09-25、scripts/ 配下）:
#
#	open(..., 'w') で encoding 未指定           2 箇所
#	subprocess.run(..., text=True) で未指定     5 箇所
#	  ← text=True は locale の既定で復号するので、
#	    子プロセスが日本語を出すと UnicodeDecodeError
#
# PYTHONUTF8=1 は open() の既定と subprocess の復号の**両方**を UTF-8 に
# するので、7 箇所を個別に直さずにこの型がまとめて消える。
#
#	実測              PYTHONIOENCODING のみ   + PYTHONUTF8=1
#	sync_guard_test.py          1                   0
#	mutate_test.py              1                   1   ← 別原因 (#1239)
export PYTHONUTF8=1

# ─── 全体を1つの複合コマンドに包む ───────────────────────────────────────
#
# **bash は実行しながらスクリプトを読み進める。** 走っている最中にこのファイルを
# 編集すると、バイト位置がずれて途中から別物を読み、あり得ない構文エラーで落ちる。
# 2026-09-20 に実際に起きた（フル実行の最中に手直しし、`syntax error near
# unexpected token` で終了。ファイル自体は正しく、bash -n も通る——**再現しない
# バグを追いかける羽目になる**）。
#
# `{ ... }` で包むと、bash は中身を全部読み切ってから実行するので編集の影響を受けない。
# 閉じ括弧はファイル末尾。
{

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FAST=0
ONLY=""
for a in "$@"; do
    case "$a" in
        --fast) FAST=1 ;;
        server|agent|frontend|scripts|rules|sdk) ONLY="$a" ;;
        -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
        *) echo "不明な引数: $a" >&2; exit 2 ;;
    esac
done

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    RED=$'\033[0;31m'; GRN=$'\033[0;32m'; YEL=$'\033[1;33m'; BLD=$'\033[1m'; NC=$'\033[0m'
else
    RED=''; GRN=''; YEL=''; BLD=''; NC=''
fi

# ─── ci.yml のどのステップを引き受けているかの宣言 ───────────────────────
#
# RUNS  … このスクリプトが回している
# SKIPS … ローカルでは回せない。**理由が要る**（空だと検査が落ちる）
#
# 宣言そのものは副作用を持たない。ci_local_covers_ci.py が読む。
RUNS()  { :; }
SKIPS() { :; }

RUNS  "server-lint:gofmt"
RUNS  "server-lint:go vet"
RUNS  "server-lint:staticcheck"
RUNS  "server-lint:golangci-lint"
RUNS  "server-lint:Build all services"
RUNS  "server-test:Unit tests (with coverage)"   # ローカルでは server:test として ./... を 1 回で回す（shard に分けない）
SKIPS "server-test:Run migrations"          "Postgres サービスが要る。docker compose up -d postgres で用意すれば手動で可能"
SKIPS "server-test:RLS fail-closed rehearsal (exclusive database)" "専用 DB が要る（他のテストと同居できない）"
SKIPS "server-test:Synthetic injection E2E (integration)"          "DB + NATS が要る。make test-integration で個別に回せる"
SKIPS "server-coverage:Every package ran in exactly one shard" "ローカルは ./... を 1 回で回すので shard が無い（漏れようがない）。分け方の検査そのものは scripts:server-test-shard で回す"
SKIPS "server-coverage:Merge coverage profiles" "ローカルは ./... を 1 回で回すのでプロファイルは初めから 1 本"
SKIPS "server-coverage:Check coverage threshold (53%)" "DB が無いと DB 依存テストが skip され 53% に届かない。DATABASE_URL があるときだけ判定する"

RUNS  "rules-validate:Validate rules/sigma and rules/yara"

RUNS  "agent-test:gofmt"
RUNS  "agent-test:staticcheck"
RUNS  "agent-test:Unit tests (with coverage)"
# ★**ここは RUNS と書かれていたが、回す段がどこにも無かった**（実測
# 2026-11-05）。349 行の agent:test は -coverprofile も -tags ebpf も付けない
# ので、カバレッジは測られていない。`ci_local_covers_ci.py` は段名だけを
# 比べるので、嘘の宣言でも通る。
#
# **手元では回せない。** CI は Linux ランナーで -tags ebpf 付きで測るが、
# この一覧を回すのは Windows の開発機で、linux 専用のパッケージと
# eBPF のビルドが要る。参考値として Linux コンテナで測ると 55.3%
# （CI は 55.6〜55.8%）。
SKIPS "agent-test:Check coverage threshold (54%)" "手元は Windows で、CI の -tags ebpf ＋ linux 専用パッケージを回せない（Linux コンテナでの参考値 55.3%。CI 実測 55.6〜55.8%）"
RUNS  "agent-test:Cross-platform vet (windows/darwin)"
SKIPS "agent-test:Generate eBPF bindings (report-only + prevention LSM)" "clang/libbpf と /sys/kernel/btf/vmlinux が要る。生成物はコミット済みなので手元では不要"
SKIPS "agent-test:Build & test the enforcing variant (ebpf prevention)" "同上（eBPF のビルドツールチェインが要る）"

RUNS  "agent-build:Build agent"
RUNS  "agent-build:Build watchdog"
SKIPS "agent-build:Generate report-only eBPF bindings (Linux only)"        "clang/libbpf が要る"
SKIPS "agent-build:Check committed eBPF bindings are up to date (Linux only)" "上の生成が前提"
SKIPS "agent-build:Check eBPF license declaration (Linux only)"            "上の生成が前提"
SKIPS "agent-build:arm64 eBPF generation, as release.yml does it (Linux only)" "clang/libbpf と arm64 の vmlinux BTF が要る（make vmlinux-arm64）"

RUNS  "server-vulncheck:govulncheck"
RUNS  "agent-vulncheck:govulncheck"

RUNS  "frontend-build:Lint"
RUNS  "frontend-build:Type check"
RUNS  "frontend-build:Mock guard"
RUNS  "frontend-build:Unit tests (Vitest)"
RUNS  "frontend-build:Build"

RUNS  "sdk-test:Python SDK tests"
RUNS  "sdk-test:TypeScript SDK typecheck"
RUNS  "sdk-test:TypeScript SDK tests"

RUNS  "scripts-test:Harness restores itself after being killed"
RUNS  "scripts-test:Mutation specs still match the tree"
RUNS  "scripts-test:Skip accounting counts what it says it counts"
RUNS  "scripts-test:Server test shards cover every package exactly once"
RUNS  "scripts-test:Go test timing reads every package summary"
RUNS  "scripts-test:The SG audit counts what it says it counts"
# この突き合わせ自身。**上の 227 行目で、このスクリプトが走り出す前に回している。**
# 番号つきの step としては出ないが、回していることに変わりはないので RUNS。
RUNS  "scripts-test:ci-local.sh still covers ci.yml"
RUNS  "scripts-test:The ratchet recalibrator only lowers"
SKIPS "scripts-test:Install helm and promtool" "退避先の自前ランナーに helm が無いため CI だけが入れる段。手元では既にある helm か docker を下の描画が使う"
RUNS  "scripts-test:Helm charts lint and render"
RUNS  "scripts-test:The public-snapshot ceiling table still matches mainline"
RUNS  "scripts-test:The public-snapshot E2E trimmer drops only absent pages"
RUNS  "scripts-test:.env.example covers what compose needs"
RUNS  "scripts-test:Doc links resolve"
RUNS  "scripts-test:SSM-sent PowerShell scripts are ASCII"
RUNS  "scripts-test:Actions are pinned to commit SHAs"
RUNS  "scripts-test:The Alertmanager check reports what it says it reports"
RUNS  "scripts-test:The migration collision radar reports unknown, not zero, when gh fails"
RUNS  "scripts-test:The CI verdict never tells you to re-run a run that never started"
RUNS  "scripts-test:The checker still fails on tables that drifted"
RUNS  "scripts-test:Plan tier tables agree across Go and the console"
RUNS  "scripts-test:The NOTICE generator still recognises copyleft"
RUNS  "scripts-test:The shipped-binary gate still fails on stale and copyleft builds"
RUNS  "scripts-test:The EC2 change log masks secrets and never fails silently"
RUNS  "scripts-test:The sync guard fails on a tree that dropped something"
RUNS  "scripts-test:The handover table can rebuild the tree it describes"
RUNS  "scripts-test:The post-snapshot hook runs its steps in the required order"
RUNS  "scripts-test:The route-spelling audit resolves routes the way gin does"
RUNS  "scripts-test:Alert rules are actually loaded"
RUNS  "scripts-test:Alert rules fire on the regressions they were written for"
RUNS  "scripts-test:The verify marker is never overwritten or released by someone else"
RUNS  "scripts-test:The verification deploy refuses to replace services while someone is verifying"
RUNS  "scripts-test:.env.example covers what compose needs"
RUNS  "scripts-test:No mutation left applied"
RUNS  "scripts-test:.env.example covers what compose needs"
SKIPS "scripts-test:Alertmanager config loads, delivers, and inhibits" "amtool と Alertmanager のコンテナが要る"

# ── CI の実行結果そのものを見るジョブ ──────────────────────────────────
#
# `ci-verdict` は `needs.*.result` を読んで「`changes` が成功したか」
# 「failure / cancelled のジョブが無いか」を判定する。**手元には対応する
# 実行結果が存在しない**ので、同じものは回せない。
#
# ただし役目は空いていない。このスクリプト自身が最後に出すまとめ
# （落ちたもの / 回していないもの / 回せなかったもの を別の欄に出し、
# 終了コードを 0 / 1 / 2 で分ける）が、手元での同じ判定にあたる。
SKIPS "ci-verdict:changes が成功していること" "CI の実行結果 (needs.*.result) を読むジョブ。手元ではこのスクリプトのまとめと終了コードが同じ役目"
SKIPS "ci-verdict:failure / cancelled のジョブが無いこと" "同上"
# 文面の選び方そのもの（割り当たらなかったのか、乗って落ちたのか）は
# scripts/ci_verdict_message_test.py が手元で押さえている。ここで回せない
# のは **生きた run のジョブ一覧**だけ。
SKIPS "ci-verdict:この run のジョブ一覧を読む（取れなくてもよい）" "生きた run を Actions API で読むステップ。判定の中身は scripts-test の ci_verdict_message_test.py が回す"
SKIPS "ci-verdict:判定スクリプトを取る（作業ツリーに触らない）" "このジョブは checkout しないので API で取る。手元には scripts/ がそのまま在る"

RUNS  "license-notice:NOTICE matches the dependencies actually shipped"

SKIPS "backup-test:Create test table and insert data"   "Postgres サービスが要る"
SKIPS "backup-test:Run backup (local mode)"             "Postgres サービスが要る"
SKIPS "backup-test:Verify backup file and checksum exist" "上の backup が前提"
SKIPS "backup-test:Verify checksum integrity"           "上の backup が前提"
SKIPS "backup-test:Drop table and restore from backup"  "Postgres サービスが要る"
SKIPS "backup-test:Verify restored data"                "上の restore が前提"

# ─── 実行 ────────────────────────────────────────────────────────────────
PASS=(); FAIL=(); SKIP=(); NOTRUN=()

# **「落ちた」と「回せなかった」を混ぜない。**
# 道具が無いだけのものを FAIL に混ぜると、本物の失敗がその中に埋もれる。
# （CI が無い間、この一覧が唯一の判断材料になる。）
need() {
    local tool="$1" fix="$2"
    command -v "$tool" >/dev/null 2>&1 && return 0
    NOTRUN+=("$tool が無い — $fix")
    return 1
}

step() {
    local label="$1"; shift
    if [ -n "$ONLY" ] && [[ "$label" != "$ONLY"* ]]; then
        return 0
    fi
    printf "\n${BLD}==> %s${NC}\n" "$label"
    if "$@"; then
        PASS+=("$label"); printf "${GRN}    OK${NC}  %s\n" "$label"
    else
        FAIL+=("$label"); printf "${RED}  FAIL${NC}  %s\n" "$label"
    fi
}

skip() { SKIP+=("$1: $2"); printf "${YEL}  SKIP${NC}  %s — %s\n" "$1" "$2"; }

# **最初に、引き受け範囲が ci.yml と一致していることを確かめる。**
# ここが古いまま走ると「回っていない検査が緑に見える」。
printf "${BLD}==> ci.yml との一致${NC}\n"
if ! python3 scripts/ci_local_covers_ci.py; then
    printf "\n${RED}ci-local.sh が ci.yml と食い違っています。上の指示どおり直してから回してください。${NC}\n"
    exit 1
fi

gofmt_clean() { local d="$1"; local out; out="$(gofmt -l "$d")"; [ -z "$out" ] || { echo "$out"; return 1; }; }

# **依存が入っていない node プロジェクトでゲートを回さない。**
#
# CI は各ジョブの頭で npm install / pip install を回している。手元でそれを
# 飛ばすと、npm スクリプトは lockfile が固定した道具ではなく**グローバルに
# 転がっている別版**を拾い、実在しない失敗を出す。
#
# 2026-09-20 に実測: sdk/typescript の node_modules が無い状態で
# `npm run typecheck` を回したら、lockfile の TypeScript 5.9.3 ではなく
# グローバルの 6.0.2 が走り、`moduleResolution=node10 は非推奨` で落ちた。
# **リポジトリは壊れていない。** これを「落ちた」に数えると、本物の失敗と
# 見分けがつかなくなる。
node_deps_ready() {
    local dir="$1"
    [ -d "$dir/node_modules" ] && return 0
    NOTRUN+=("$dir の node_modules が無い — (cd $dir && npm ci) が要る")
    return 1
}

step "server:gofmt"        bash -c 'cd server && gofmt -l . | tee /dev/stderr | { ! read -r _; }'
step "server:go vet"       bash -c 'cd server && go vet ./...'
# GOOS=linux は CI (ubuntu) に揃えるため。理由は下の agent:staticcheck と同じ。
need staticcheck "go install honnef.co/go/tools/cmd/staticcheck@v0.7.0" \
    && step "server:staticcheck" bash -c 'cd server && GOOS=linux staticcheck ./...'
# CI と同じ引数で回す。**フル走査にしない** —— 既存バックログは段階導入の方針で
# 外してあるので、./... だけにすると CI が通すものをここが落とし、
# 「この警告は無視していい」を学習させてしまう（ci.yml:295 と揃えること）。
#
# 古い golangci-lint は新しい Go を読めずに「実行できない」で終わる。
# それは**ゲートの失敗ではない**ので、落ちたものに混ぜない。
run_golangci() {
    local out rc
    out="$(cd server && golangci-lint run --new-from-merge-base=origin/main ./... 2>&1)"; rc=$?
    printf '%s\n' "$out"
    if [ $rc -ne 0 ] && printf '%s' "$out" | grep -q "can't load config"; then
        return 99
    fi
    return $rc
}
if need golangci-lint "https://golangci-lint.run/welcome/install/"; then
    printf "\n${BLD}==> server:golangci-lint${NC}\n"
    run_golangci; rc=$?
    if [ $rc -eq 0 ]; then
        PASS+=("server:golangci-lint"); printf "${GRN}    OK${NC}  server:golangci-lint\n"
    elif [ $rc -eq 99 ]; then
        NOTRUN+=("server:golangci-lint — 手元の版が go.mod の Go 版より古い。CI と同じ版を手元の toolchain で入れ直す: go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.12.2 （版は ci.yml の golangci-lint-action の version と合わせる。2026-09-24 実測: 配布物の v2.5.0 は go1.25 ビルドで go 1.26.6 の go.mod を読めず、@v2.5.0 を go install しても go1.24.7 になる。CI 固定版の @v2.12.2 なら go1.26.8 で入り 0 issues）")
        printf "${YEL}  回せず${NC}  server:golangci-lint\n"
    else
        FAIL+=("server:golangci-lint"); printf "${RED}  FAIL${NC}  server:golangci-lint\n"
    fi
fi
if [ "$FAST" = 1 ]; then
    skip "server:test+coverage" "--fast"
else
    # テストは回す。**カバレッジ閾値 (53%) は DB がある時だけ判定する。**
    #
    # CI は Postgres サービス付きで回すので 54.2% 出るが、DB が無い手元では
    # DB 依存のテストが大量に skip される（internal/store だけで 191 件）。
    # 実測 20.8%。**この環境では閾値を原理的に満たせない。**
    # それを「落ちた」と出すと、毎回赤が 1 件並ぶことになり、
    # **本物の失敗が埋もれる**（この一覧はそれを避けるために作っている）。
    step "server:test" bash -c 'cd server && go test -race -timeout 600s -coverprofile=coverage.out -covermode=atomic ./...'
    if [ -n "${TEST_DB_URL:-${DATABASE_URL:-}}" ]; then
        step "server:coverage>=53" bash -c 'cd server && go tool cover -func=coverage.out | grep "^total:" | awk "{print \$3}" | tr -d % | { read -r p; echo "coverage=${p}%"; awk -v p="$p" "BEGIN{exit !(p>=53)}"; }'
    else
        cov="$( (cd server && go tool cover -func=coverage.out 2>/dev/null | grep '^total:' | awk '{print $3}') || true )"
        NOTRUN+=("server:coverage>=53 — DB が無いと DB 依存テストが skip され、CI と比較できない（この環境の実測 ${cov:-不明}。CI は Postgres 付きで 54.2%）")
    fi
    # **-o を付ける。** 付けないと go build が server/ 直下に api / ingestion /
    # detection という実体を落とし、作業ツリーを汚す（CI はクリーンな checkout
    # なので気づかない。実際この変更を書いている最中に 3 本コミットしかけた）。
    step "server:build"         bash -c 'cd server && go build -o /tmp/edr-api-local ./cmd/api/... && go build -o /tmp/edr-ingestion-local ./cmd/ingestion/... && go build -o /tmp/edr-detection-local ./cmd/detection/...'
fi
need govulncheck "go install golang.org/x/vuln/cmd/govulncheck@v1.6.0 （★ 入れても vuln.go.dev への外向き通信が要る。2026-09-24 実測: エージェントプロキシがこのホストを拒否し Forbidden になる。入れれば回るとは限らない）" \
    && step "server:govulncheck" bash -c 'cd server && govulncheck ./...'

step "agent:gofmt"         bash -c 'cd agent && gofmt -l . | tee /dev/stderr | { ! read -r _; }'
# **GOOS を CI に揃える。** staticcheck はビルド構成ごとに解析するので、手元の
# GOOS で回すと CI に無い赤が出る。実測 (2026-09-24, Windows):
#
#   internal/collector/process_stats_mem.go:30: const memUnknown is unused (U1000)
#   internal/collector/process_stats_mem.go:35: const memNoUserSpace is unused (U1000)
#
# この 2 つは process_stats_linux.go と process_stats_darwin.go が使っており、
# **消すと Linux と macOS のビルドが壊れる。** GOOS=linux では 0 件（CI と一致）。
#
# タグ 3 通りも ci.yml と揃える —— ビルドタグで分かれたファイルの指摘は
# 片方でしか出ないため（ci.yml の同じ箇所に同じ理由が書いてある）。
command -v staticcheck >/dev/null 2>&1 \
    && step "agent:staticcheck" bash -c 'cd agent && GOOS=linux staticcheck ./... && GOOS=linux staticcheck -tags ebpf ./...'
# `-tags "ebpf prevention"` だけは回せない。bpf2go の生成物のうち prevention 系
# (PreventionLSMObjects / TamperLSMObjects / CredAccessLSMObjects /
# HostIntegrityMonitorObjects) はコミットされておらず、ci.yml は staticcheck の
# 前段で生成している。手元ではその生成に clang + CO-RE が要る。
# **黙って通さずに「回せず」として数える。**
NOTRUN+=("agent:staticcheck -tags \"ebpf prevention\" — prevention 系の bpf2go 生成物が未コミット（ci.yml は前段で生成する）")
step "agent:test"          bash -c 'cd agent && go test -race -timeout 120s ./...'
step "agent:cross-vet"     bash -c 'cd agent && GOOS=windows GOARCH=amd64 go vet ./... && GOOS=darwin GOARCH=arm64 go vet ./...'
if [ "$FAST" = 1 ]; then
    skip "agent:build" "--fast"
else
    step "agent:build"     bash -c 'cd agent && go build -ldflags="-s -w" -o /tmp/edr-agent-local ./cmd/agent/... && go build -ldflags="-s -w" -o /tmp/edr-watchdog-local ./cmd/watchdog/...'
fi
command -v govulncheck >/dev/null 2>&1 \
    && step "agent:govulncheck" bash -c 'cd agent && govulncheck ./...'

step "rules:validate"      bash -c 'cd server && go run ./cmd/validate-rules -dir ../rules'

if node_deps_ready frontend; then
step "frontend:lint"       bash -c 'cd frontend && npm run lint'
step "frontend:tsc"        bash -c 'cd frontend && npx next typegen && npx tsc --noEmit'
step "frontend:mock-guard" bash -c 'cd frontend && node scripts/check-mock-guards.mjs'
if [ "$FAST" = 1 ]; then
    skip "frontend:test" "--fast"
    skip "frontend:build" "--fast"
else
    step "frontend:test"   bash -c 'cd frontend && npm test'
    step "frontend:build"  bash -c 'cd frontend && npm run build'
fi
fi

if [ "$FAST" = 1 ]; then
    skip "sdk" "--fast"
else
    if python3 -c "import pytest" 2>/dev/null; then
        step "sdk:python"  bash -c 'cd sdk/python && pytest -q'
    else
        NOTRUN+=("sdk:python — pytest が無い（pip install -r sdk/python/requirements-dev.txt）")
    fi
    if node_deps_ready sdk/typescript; then
        step "sdk:ts-typecheck" bash -c 'cd sdk/typescript && npm run typecheck'
        step "sdk:ts-test"      bash -c 'cd sdk/typescript && npm test'
    fi
fi

# **変異ハーネスの自己回復。17 本のうち 16 本がこの機で回る。**
#
# 以前は丸ごと SKIPS にしていた（#1239）。落ちていたのは 2 種類で、
# どちらもハーネスではなく**テスト側が POSIX を前提にしていた**:
#
#	3 本  check.sh を shebang 任せで直接実行していた。Windows は shebang を
#	      解釈せず chmod も効かないので WinError 193。ハーネスは「検査コマンドを
#	      実行できなかった」として 2 を返し、AssertionError: 2 != 0 になる
#	      → `sh` を前に置いて移植可能にした
#	1 本  他プロセスの SIGTERM を捕まえる。**Windows では原理的に無理**
#	      （send_signal(SIGTERM) は TerminateProcess）。実測でハンドラは走らず
#	      終了コード 1 で即死 → skipIf(os.name == 'nt') に理由を添えた
#
# **残る 1 本は CI (ubuntu) で回る。** 丸ごと飛ばしていた間は、この機で
# 「殺されても木を元に戻す」が一切試されていなかった。
step "scripts:mutate"      python3 scripts/mutate_test.py
step "scripts:mutations"   python3 scripts/run_mutations.py --check
step "scripts:skip-report" python3 scripts/skip_report_test.py
step "scripts:server-test-shard" python3 scripts/server_test_shard_test.py
step "scripts:go-test-timing" python3 scripts/go_test_timing_test.py
step "scripts:ratchets"    python3 scripts/recalibrate_ratchets_test.py
step "scripts:ratchet-mirror" python3 scripts/ratchet_mirror_test.py
step "scripts:trim-e2e" python3 scripts/trim_e2e_test.py
step "scripts:migration-radar" python3 scripts/migration_collision_radar_test.py
step "scripts:ci-verdict-message" python3 scripts/ci_verdict_message_test.py
step "scripts:plan-tier-self" python3 scripts/plan_tier_tables_agree_test.py
step "scripts:plan-tier"      python3 scripts/plan_tier_tables_agree.py
if command -v alertmanager >/dev/null 2>&1 || [ -x ./alertmanager ]; then
    step "scripts:alertmanager-check" python3 scripts/check_alertmanager_test.py
    # SG 監査の**判定だけ**を見ます（AWS は呼びません）。
    # 実 AWS に当てる方は sg-audit.yml（週 1。OIDC が要るので手元では回りません）。
    step "scripts:sg-audit-test" python3 scripts/sg_audit_test.py
else
    NOTRUN+=("scripts:alertmanager-check — Alertmanager のバイナリが無い（scripts/check-alertmanager.sh を1度走らせると入る）")
fi
# helm chart の描画。helm も docker も無ければ**走らなかったものとして記録**する
# （この検査自身は skip しないが、手元走行では「走らせていない」と残す）。
if command -v helm >/dev/null 2>&1 || command -v docker >/dev/null 2>&1; then
    step "scripts:helm-render" bash scripts/helm_charts_render.sh
else
    NOTRUN+=("scripts:helm-render — helm も docker も無い（どちらかを入れると走る）")
fi
step "scripts:verify-marker" python3 scripts/verify_marker_test.py
step "scripts:deploy-marker" python3 deploy/scripts/ci_deploy_marker_test.py
step "scripts:notice"      python3 scripts/gen_notice_test.py
step "scripts:shipped"     python3 scripts/check_shipped_binaries_test.py
if [ "$(uname -s)" = Linux ]; then
    step "scripts:edr-change"  python3 scripts/edr_change_test.py
else
    NOTRUN+=("scripts:edr-change — 検証 EC2 用の道具で Linux 専用（Docker なら python:3.12-slim で走る）")
fi
step "scripts:sync-guard"  python3 scripts/sync_guard_test.py
step "scripts:handover"    python3 scripts/handover_timeouts_test.py
step "scripts:after-snapshot" python3 scripts/after_snapshot_test.py
step "scripts:prom-rules"  bash -c 'python3 scripts/check_prometheus_rules.py && python3 scripts/check_prometheus_rules_test.py'
# 綴り違いの走査が経路を取り違えないこと（合成の木で見る）。node が要る。
step "scripts:route-spelling" python3 scripts/audit_route_spelling_test.py
# promtool は Docker の prom/prometheus:v2.52.0 を使う（手元に promtool があればそれ）。
# deploy/prometheus/tests/ の試験は全部この 1 本で回る。名前をここに書かないこと。
# 終了コード 2 は「走らせられなかった」—— 落ちたものに混ぜず NOTRUN に積む。
if [ -z "$ONLY" ] || [[ "scripts:prom-rule-tests" == "$ONLY"* ]]; then
    printf "\n${BLD}==> scripts:prom-rule-tests${NC}\n"
    bash scripts/check-prometheus-rule-tests.sh; rc=$?
    if [ $rc -eq 0 ]; then
        PASS+=("scripts:prom-rule-tests"); printf "${GRN}    OK${NC}  scripts:prom-rule-tests\n"
    elif [ $rc -eq 2 ]; then
        NOTRUN+=("scripts:prom-rule-tests — promtool も docker も無い、または docker が起動しない（PROMTOOL=/path/to/promtool で指せる）")
        printf "${YEL}  回せず${NC}  scripts:prom-rule-tests\n"
    else
        FAIL+=("scripts:prom-rule-tests"); printf "${RED}  FAIL${NC}  scripts:prom-rule-tests\n"
    fi
fi
# compose が渡す用意をしている env に、.env.example が書く場所を示していること。
# python3 だけで走る走査なので、ここは CI と同じものを回せる。
step "scripts:env-example" python3 scripts/check_env_example.py
# 文書どうしのリンクが辿れること（コードへの参照は見ない）。
step "scripts:doc-links"   python3 scripts/check_doc_links.py
# SSM で送る .ps1 が ASCII だけであること（注記も含めて）。ssm-run-ps.sh は
# 送る前にファイル全体を検査して落ちる（paramfile を cp932 として復号するため）。
step "scripts:ps1-ascii"   python3 scripts/check_ps1_ascii.py
# action が commit SHA で固定されていること（タグは動く）。
step "scripts:action-pins" python3 scripts/check_action_pins.py
step "scripts:no-mutation-left" bash -c '[ ! -f .mutate-journal.json ] || { echo "変異が残ったまま:"; cat .mutate-journal.json; false; }'
# CI は先に go mod download / npm install を回している。前提が無いと
# 「判定できない依存がある」で落ちるが、それは NOTICE の問題ではない。
step "license:notice" bash -c '(cd server && go mod download) && (cd agent && go mod download) && python3 scripts/gen_notice.py --check'

# ─── まとめ ──────────────────────────────────────────────────────────────
printf "\n${BLD}────────────── まとめ ──────────────${NC}\n"
printf "${GRN}通過 %d${NC} / ${RED}失敗 %d${NC} / ${YEL}スキップ %d${NC} / ${YEL}回せず %d${NC}\n" \
    "${#PASS[@]}" "${#FAIL[@]}" "${#SKIP[@]}" "${#NOTRUN[@]}"
if [ "${#FAIL[@]}" -gt 0 ]; then
    printf "\n${RED}落ちたもの:${NC}\n"
    for f in "${FAIL[@]}"; do printf "  - %s\n" "$f"; done
fi
if [ "${#SKIP[@]}" -gt 0 ]; then
    printf "\n${YEL}回していないもの（緑ではない）:${NC}\n"
    for s in "${SKIP[@]}"; do printf "  - %s\n" "$s"; done
fi
if [ "${#NOTRUN[@]}" -gt 0 ]; then
    printf "\n${YEL}回せなかったもの（落ちたのではない。緑でもない）:${NC}\n"
    for n in "${NOTRUN[@]}"; do printf "  - %s\n" "$n"; done
fi
printf "\nDB/NATS が要るもの（統合テスト・backup・RLS リハーサル）はここでは回していません。\n"
printf "必要なら docker compose up -d postgres nats-1 のうえで make test-integration。\n"

# 終了コードで 3 状態を区別する。**「回せなかった」を 0 で返さない** ——
# CI が無い間、これを見て「通った」と判断されると意味が反転する。
#   0 … 回したものが全て通った（回せなかったものも無い）
#   1 … 落ちたものがある
#   2 … 落ちてはいないが、回せていない検査がある
if [ "${#FAIL[@]}" -gt 0 ]; then
    exit 1
elif [ "${#NOTRUN[@]}" -gt 0 ]; then
    printf "\n${YEL}落ちたものはありませんが、回せていない検査があります（終了コード 2）。${NC}\n"
    exit 2
fi
exit 0

}
