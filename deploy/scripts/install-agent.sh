#!/bin/bash
# EDR Agent インストールスクリプト (Linux / macOS)
# 使用方法:
#   curl -fsSL https://your-edr-server.com/install.sh | sudo bash -s -- \
#     --server https://your-edr-server.com \
#     --token YOUR_ENROLLMENT_TOKEN
#   sudo bash install-agent.sh --uninstall
#
# ## このスクリプトはサーバのインストーラを取ってきて流すだけ
#
# 以前はここに独自の手順を持っていたが、**端末まで届いたことが無かった**:
#
#   - 登録先の ${EDR_SERVER}/grpc/v1/enroll はサーバに存在しない。登録で必ず
#     失敗し、サービス登録の手前で止まっていた
#   - download_agent は info の出力ごと $(...) で受けていたので、バイナリの
#     パスに文字列が混ざっていた
#   - 仮に通っても、入れるのはエージェント単体の edr-agent.service で、
#     ProtectSystem=strict のため /etc/edr-agent に書けなかった。自動更新は
#     新しい実体を /etc/edr-agent に置いてウォッチドッグに入れ替えてもらう形
#     なので、更新は置けず、置けても入れ替える者がいない
#     （2026-09-29、RHEL 機がエージェント単体の構成で更新を置いて終了し、
#     誰も起こさず約 3 時間黙った）
#
# 入れ方が複数あると、直すたびに片方が置き去りになる。サーバが配る
# インストーラ（/api/v1/installer/...、管理画面が案内しているもの）に寄せる。
# あちらはウォッチドッグを入れ、エージェント単体の旧 unit を外す。

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC} $*" >&2; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*" >&2; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

EDR_SERVER=""
ENROLL_TOKEN=""
UNINSTALL=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server)    EDR_SERVER="${2:-}"; shift 2 ;;
        --token)     ENROLL_TOKEN="${2:-}"; shift 2 ;;
        --uninstall) UNINSTALL=1; shift ;;
        --dir)       warn "--dir は使えなくなりました（/opt/edr-agent に入ります）"; shift 2 ;;
        *) warn "Unknown argument: $1"; shift ;;
    esac
done

[[ $EUID -ne 0 ]] && error "root権限が必要です (sudo で実行してください)"

case "$(uname -s)" in
    Linux)  OS="linux" ;;
    Darwin) OS="darwin" ;;
    *) error "サポートされていないOS: $(uname -s)" ;;
esac
case "$(uname -m)" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) error "サポートされていないアーキテクチャ: $(uname -m)" ;;
esac

# ─── Uninstall ────────────────────────────────────────────────
# ウォッチドッグの unit と、以前のエージェント単体の unit の両方を外す。
# ログと隔離ファイルは調査のために残す。
uninstall() {
    info "EDR エージェントをアンインストール中..."
    if [[ "$OS" == "linux" ]]; then
        for unit in edr-watchdog edr-agent; do
            systemctl stop "$unit" 2>/dev/null || true
            systemctl disable "$unit" 2>/dev/null || true
            rm -f "/etc/systemd/system/${unit}.service"
        done
        systemctl daemon-reload
    else
        launchctl bootout system/com.edrplatform.agent 2>/dev/null \
            || launchctl unload /Library/LaunchDaemons/com.edrplatform.agent.plist 2>/dev/null || true
        rm -f /Library/LaunchDaemons/com.edrplatform.agent.plist
    fi
    rm -rf /opt/edr-agent /etc/edr-agent
    info "アンインストール完了 (ログは保存されています: /var/log/edr-agent)"
}

if [[ "$UNINSTALL" == 1 ]]; then
    uninstall
    exit 0
fi

[[ -z "$EDR_SERVER" ]]   && error "--server が必要です (例: https://edr.company.com)"
[[ -z "$ENROLL_TOKEN" ]] && error "--token が必要です"
command -v curl &>/dev/null || error "curl が必要です"

# ─── サーバのインストーラを取ってきて流す ─────────────────────
if [[ "$OS" == "linux" ]]; then
    SCRIPT_URL="${EDR_SERVER%/}/api/v1/installer/linux/${ARCH}"
else
    SCRIPT_URL="${EDR_SERVER%/}/api/v1/installer/script/darwin/${ARCH}"
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
info "サーバのインストーラを取得中: $SCRIPT_URL"
curl -fsSL --connect-timeout 30 --retry 3 "$SCRIPT_URL" -o "$tmp" \
    || error "インストーラを取得できません: $SCRIPT_URL"
# 取れたものがシェルスクリプトであること（プロキシの案内 HTML などを流さない）。
head -n 1 "$tmp" | grep -q '^#!/bin/bash' \
    || error "サーバが bash スクリプト以外を返しました: $SCRIPT_URL"

# token は URL に載せず引数で渡す（アクセスログに残さない）。
bash "$tmp" --server "$EDR_SERVER" --token "$ENROLL_TOKEN" --service
