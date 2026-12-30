# --- release verification: begin ---
#
# 管理画面が配る Linux / macOS インストーラ（unixInstallScript）に差し込む、
# 落としたバイナリの照合。**関数と鍵は deploy/install/install.sh の写し**で、
# installer_verify_parity_test.go が一字一句の一致を見ている（見直し B18）。
# 写しの外（下の 5 つの小道具と TMP_DIR）だけがこのファイル固有。
#
# 照合の水準は deploy/install と同じ:
#   EDR_VENDOR_KEY_FINGERPRINT（または --vendor-key-fingerprint）を帯域外で
#   受け取って渡したとき → 埋め込み鍵の指紋を照合し、release.json の署名を検証し、
#   その中の sha256 とバイナリを照合する（配布サーバを信じなくてよい）
#   渡さないとき → サーバのチェックサム API（.sha256）と照合する。転送中の破損と、
#   配布ディレクトリのバイナリだけが差し替えられた場合を止める。警告を出す
# どちらでも、合わなければ据えずに止まる。
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/edr-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT
warn()     { printf '[WARN]  %s\n' "$*" >&2; }
error()    { printf '[!] %s\n' "$*" >&2; exit 1; }
section()  { printf '\n==> %s\n' "$*"; }
step()     { printf '    -> %s\n' "$*"; }
http_get() { curl -fsSL --connect-timeout 30 --retry 3 "$1" -o "$2"; }
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  error "sha256sum も shasum もありません。落としたバイナリを照合できないので中止します。"
fi

VENDOR_PUBLIC_KEY_PEM='-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpZbcYaJEzqeApKFM9qlMvzqGSwhQ
DIyAWBUvjwIXLQnK3bUmCPDvPGxJ0vuHf8/DeXI1kCge7Xhh2uIE4PHK4g==
-----END PUBLIC KEY-----'

MANIFEST_FILE=""

vendor_key_fingerprint() {
    printf '%s\n' "$VENDOR_PUBLIC_KEY_PEM" \
        | openssl pkey -pubin -outform DER 2>/dev/null \
        | openssl dgst -sha256 2>/dev/null \
        | awk '{print $NF}'
}

verify_release_manifest() {
    section "Verifying release authenticity"

    local want="${EDR_VENDOR_KEY_FINGERPRINT:-}"
    if [ -z "$want" ]; then
        warn "EDR_VENDOR_KEY_FINGERPRINT が指定されていません。"
        warn "この初回インストールは**認証されていません** —— バイナリもチェックサムも"
        warn "このスクリプト自身も、同じサーバから降ってきたものです。配布サーバが"
        warn "侵害されていた場合、それを検出する手段はありません。"
        warn "帯域外での検証手順: docs/ops/初回インストールの帯域外検証.md"
        return 0
    fi

    if ! command -v openssl &>/dev/null; then
        error "EDR_VENDOR_KEY_FINGERPRINT が指定されていますが openssl がありません。
検証できない以上、続けると「検証したつもり」になるので中止します。
openssl を入れるか、指定を外して（認証されないことを承知で）再実行してください。"
    fi

    # 1) 埋め込まれた鍵が、帯域外で受け取った値と同じものか。
    #    **ここだけがサーバの外から来た情報**で、信頼の起点になる。
    # `|| true` が要る。`set -euo pipefail` の下では、openssl が失敗した時点で
    # **この代入そのものがスクリプトを落とす** —— 下の「算出できません」という
    # 診断に辿り着かない。算出できなかったことは空文字で受けて、下で説明する。
    local got
    got="$(vendor_key_fingerprint || true)"
    # 比較は大小文字とコロンを無視する（人が貼る値なので表記が揺れる）。
    local want_n got_n
    want_n="$(printf '%s' "$want" | tr -d ': \t' | tr 'A-F' 'a-f')"
    got_n="$(printf '%s' "$got" | tr -d ': \t' | tr 'A-F' 'a-f')"
    if [ -z "$got_n" ] || [ "$want_n" != "$got_n" ]; then
        error "ベンダ公開鍵のフィンガープリントが一致しません。
  期待 (帯域外): ${want_n}
  このスクリプト: ${got_n:-（算出できません）}
**このスクリプトは我々が配ったものではない可能性があります。** 中止します。"
    fi
    step "Vendor key fingerprint matches the out-of-band value"

    # 2) その鍵で release.json の署名を検証する。
    local man="${TMP_DIR}/release.json" sig_b64="${TMP_DIR}/release.json.sig"
    if ! http_get "${SERVER_URL}/api/v1/agents/release-manifest" "$man"; then
        error "リリースマニフェストを取得できません。署名された一覧が無い配布元からは入れません。"
    fi
    if ! http_get "${SERVER_URL}/api/v1/agents/release-manifest.sig" "$sig_b64"; then
        error "リリースマニフェストの署名を取得できません。"
    fi

    local key="${TMP_DIR}/vendor.pem" sig_der="${TMP_DIR}/release.json.sig.der"
    printf '%s\n' "$VENDOR_PUBLIC_KEY_PEM" > "$key"
    # 署名は ASN.1 DER を base64 にしたもの（server/internal/license の SignDetached）。
    tr -d '\r\n \t' < "$sig_b64" | openssl base64 -d -A > "$sig_der" 2>/dev/null \
        || error "署名を base64 として読めません。"

    if ! openssl dgst -sha256 -verify "$key" -signature "$sig_der" "$man" >/dev/null 2>&1; then
        error "リリースマニフェストの署名を検証できません。
配布物が差し替えられているか、サーバが別の鍵で署名しています。中止します。"
    fi
    step "Release manifest signature verified"

    MANIFEST_FILE="$man"
}

manifest_sha256() {
    local filename="$1"
    [ -n "$MANIFEST_FILE" ] || return 1
    awk -v want="$filename" '
        /"filename"/ {
            fn = $0
            sub(/.*"filename"[[:space:]]*:[[:space:]]*"/, "", fn)
            sub(/".*/, "", fn)
        }
        /"sha256"/ {
            if (fn == want) {
                s = $0
                sub(/.*"sha256"[[:space:]]*:[[:space:]]*"/, "", s)
                sub(/".*/, "", s)
                print s
                exit
            }
        }
    ' "$MANIFEST_FILE"
}

verify_sha256() {
    local file="$1" filename="$2" checksum_url="$3"
    local tmp_sha="${TMP_DIR}/${filename}.sha256"
    local expected actual

    # **期待値の出どころが 2 通りある。** 署名済みマニフェストが検証できていれば
    # そちらを使う —— そこはベンダ鍵に繋がっているので、サーバを信じなくてよい。
    # 検証していない場合だけ、サーバのチェックサム API に落ちる（＝転送中に壊れて
    # いないことしか言えない、従来どおりの弱い検証）。
    if [ -n "$MANIFEST_FILE" ]; then
        step "Verifying SHA-256 against the signed release manifest"
        expected="$(manifest_sha256 "$filename")"
        if [ -z "$expected" ]; then
            error "署名済みマニフェストに ${filename} がありません。
この配布元は、この構成向けの配布物を署名していません。中止します。"
        fi
    else
        step "Downloading checksum"
        if ! http_get "$checksum_url" "$tmp_sha"; then
            error "Failed to download checksum for ${filename}."
        fi

        step "Verifying SHA-256 checksum (unauthenticated: server-provided)"
        # The checksum endpoint returns JSON: {"...","checksum":"<hex>"}. Extract the
        # 64-char hex without jq; fall back to the first token for plain-text formats.
        expected="$(sed -n 's/.*"checksum"[[:space:]]*:[[:space:]]*"\([0-9a-fA-F]\{64\}\)".*/\1/p' "$tmp_sha" | head -n1)"
        [ -n "$expected" ] || expected="$(awk '{print $1}' "$tmp_sha")"
    fi

    if command -v sha256sum &>/dev/null; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    else
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    fi

    if [ -z "$expected" ]; then
        error "Checksum file is empty for ${filename}."
    fi

    if [ "$expected" != "$actual" ]; then
        error "Checksum mismatch for ${filename}!
  Expected: ${expected}
  Got:      ${actual}
The download may be corrupted or tampered with."
    fi

    step "Checksum verified: ${actual:0:16}..."
}
# --- release verification: end ---
