//go:build windows

package collector

import (
	"os"
	"testing"

	syswin "golang.org/x/sys/windows"
)

// 自分自身は保護プロセスではない。ここが true になると、開けない普通の
// プロセスまで「OS の設計どおり」として見逃す。
func TestOwnProcessIsNotProtected(t *testing.T) {
	if isProtectedProcess(uint32(os.Getpid())) {
		t.Fatal("自分自身が保護プロセスと判定されました")
	}
}

// System (PID 4) はどの Windows でも保護プロセス（0x72）。問い合わせ自体が
// 断られる環境（権限の弱い利用者）では判定できないので飛ばす。
func TestSystemProcessIsProtected(t *testing.T) {
	if !isProtectedProcess(4) {
		t.Skip("PID 4 の保護種別を問い合わせられませんでした（権限の弱い環境）")
	}
}

// 存在しない PID は保護プロセスではない（false 側に倒れる）。
func TestMissingProcessIsNotProtected(t *testing.T) {
	if isProtectedProcess(0xFFFFFFF0) {
		t.Fatal("存在しない PID が保護プロセスと判定されました")
	}
}

// 列挙の後に終わったプロセス（存在しない PID）は「断られた」ではなく
// 「終了していた」に数えること。以前は 87 が fs.ErrNotExist に当たらず
// 断られた側に入り、memscan を failed にしていた（1.4.45 の ENDPOINT-01）。
func TestAnExitedProcessIsGoneNotDenied(t *testing.T) {
	_, _, skip := scanProcessMemoryStats(0xFFFFFFF0, "gone.exe", nil)
	if skip != skipGone {
		t.Fatalf("存在しない PID の skip = %v, want skipGone（断られた側に数えると、"+
			"保護されていないのに開けなかったプロセスとして劣化アラートが鳴ります）", skip)
	}
	if got := classifyOpenProcessErr(syswin.ERROR_ACCESS_DENIED); got != skipDenied {
		t.Errorf("ERROR_ACCESS_DENIED = %v, want skipDenied（本物の拒否まで終了扱いにしない）", got)
	}
}
