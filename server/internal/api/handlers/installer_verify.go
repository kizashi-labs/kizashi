package handlers

import (
	_ "embed"
	"strings"
)

// ─── 管理画面が配るインストーラの、落としたバイナリの照合（見直し B18）────────
//
// **以前の生成スクリプトは、落としたバイナリのハッシュも署名も見ていなかった。**
// 見ていたのは「1 MB 以上で、先頭が ELF / MZ か」だけで、配布ディレクトリの
// バイナリが差し替えられていれば、そのまま root / 管理者で --enroll を走らせ、
// サービスとして据えていた。一方 deploy/install のインストーラは、
//
//	帯域外の指紋あり → 埋め込み鍵の指紋 → release.json の署名 → sha256
//	指紋なし       → サーバのチェックサム API（.sha256）→ sha256（警告つき）
//
// と照合している。同じ水準にするため、**照合の部品は deploy/install から写す**:
//
//	installer_verify/unix.sh     deploy/install/install.sh の鍵と 4 関数
//	                             （vendor_key_fingerprint / verify_release_manifest /
//	                             manifest_sha256 / verify_sha256）を一字一句
//	installer_verify/windows.ps1 deploy/install/install.ps1 の鍵と 4 関数を、
//	                             注記の行だけ落として（出力は ASCII だけにするため）
//
// 写しが元とずれると installer_verify_parity_test.go が落とす。鍵そのものは
// agent/internal/vendorsig の TestVendorKeyMatchesTheInstallers も見ている。
// 書き直さずに写したのは、照合の規則（どちらの期待値を使うか・何が無ければ
// 止まるか）を 2 か所で別々に保守しないため。
//
// **生成スクリプト自身は同じサーバから降ってくる。** だから指紋を渡さない限り、
// サーバそのものを取られた場合は防げない —— deploy/install と同じで、そのことを
// 警告として出す。指紋なしでも止まるのは、転送中の破損と、配布ディレクトリの
// バイナリだけが差し替えられた場合（.sha256 は差し替え前のまま）。

//go:embed installer_verify/unix.sh
var unixVerifyFragmentRaw string

//go:embed installer_verify/windows.ps1
var windowsVerifyFragmentRaw string

// 作業ツリーの改行に左右されないよう LF に揃える（PowerShell はどちらでも読むが、
// 写しの照合と、bash の `$'\r'` を避けるため）。
var (
	unixVerifyFragment    = strings.ReplaceAll(unixVerifyFragmentRaw, "\r\n", "\n")
	windowsVerifyFragment = strings.ReplaceAll(windowsVerifyFragmentRaw, "\r\n", "\n")
)

// agentChecksumURL is the server's checksum API for a binary, the same URL
// deploy/install asks when no out-of-band fingerprint is given.
func agentChecksumURL(serverURL, goos, arch, binary string) string {
	return strings.TrimRight(serverURL, "/") + "/api/v1/agents/download/checksum?platform=" + goos +
		"&arch=" + arch + "&binary=" + binary
}
