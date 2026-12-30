package agentlock

import (
	"errors"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrImageUnavailable は、走っているプロセスの実体パスを OS から引けなかった
// ことを表す。**「別物だった」とは違う。** 引けなかっただけで殺すのをやめると
// 多重起動が残り、引けなかったのに殺すと無関係なプロセスを殺しうるので、
// 呼び出し側が区別できるようにしてある。
var ErrImageUnavailable = errors.New("プロセスの実行ファイルパスを取得できません")

// SameImage は、記録した実体パスと OS が今報告する実体パスが同じものを
// 指しているかを判定する。
//
// 完全一致は求めない。Linux では削除・入れ替え済みのバイナリに対して
// /proc/<pid>/exe が " (deleted)" を付ける（**自己更新の直後は必ずこれになる**）し、
// Windows は大文字小文字を区別しない。ここで厳しくしすぎると、正常な更新の
// 直後に「別物だ」と判断して孤児を残すことになる。
func SameImage(recorded, actual string) bool {
	a := normalizeImage(recorded)
	b := normalizeImage(actual)
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	// 置き場が変わっている可能性（アンインストール後の再インストールなど）は
	// ファイル名で拾う。ロック自体が identity の証明なので、ここは**殺す直前の
	// 明らかな食い違いだけを止める**二重確認である。
	return filepath.Base(a) == filepath.Base(b)
}

func normalizeImage(p string) string {
	p = strings.TrimSuffix(strings.TrimSpace(p), " (deleted)")
	if p == "" {
		return ""
	}
	p = filepath.Clean(p)
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	return p
}
