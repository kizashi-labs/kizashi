//go:build darwin

package main

import (
	"errors"
	"os"
	"os/exec"
	"time"
)

// launchDaemonsDir は launchd のシステムデーモンの plist の置き場。
// インストーラはどれも /Library/LaunchDaemons/<ラベル>.plist に書く。
const launchDaemonsDir = "/Library/LaunchDaemons"

// newInstallBinarySystem は launchd の手当てを組む。
//
// ラベルを付ける処理（Linux の restorecon、Windows の DACL）は要らない。
// 入れ替えの写しは中身だけを書き写した新しいファイルなので、ダウンロードした
// 実体に付いていた com.apple.quarantine は引き継がれない。**これが要る。**
// Apple Silicon では quarantine の付いたアドホック署名の実体は初めての実行で
// AMFI に止められ "Killed: 9" で起動しない。cp は quarantine ごと写す（-X でも
// 残る）ので、手で cp して入れ替えると踏む。
//
// 実測（2026-10-18、macOS 15.8 / M1）: quarantine 付きを cp・cp -X・cp -c で
// 写すと 3/3 で Killed: 9、cat で写すと起動した。走ったことのある実体を同じ
// inode のまま cp / cat > で上書きしても 3/3 で起動した（よく言われる「上書き
// すると覚えている署名と食い違う」はこの版では再現しない）。
func newInstallBinarySystem() (*installBinarySystem, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("root で実行してください（sudo edr-agent install-binary …）")
	}
	if _, err := exec.LookPath("launchctl"); err != nil {
		return nil, errors.New("launchctl が見つかりません")
	}
	l := launchd{dir: launchDaemonsDir, launchctl: "launchctl", stopTimeout: 30 * time.Second}
	return &installBinarySystem{service: l, show: l.show}, nil
}
