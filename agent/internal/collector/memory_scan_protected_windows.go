//go:build windows

package collector

import (
	"errors"
	"unsafe"

	syswin "golang.org/x/sys/windows"
)

const (
	// processQueryLimitedInformation is granted for protected processes even
	// when PROCESS_QUERY_INFORMATION is refused.
	processQueryLimitedInformation = 0x1000
	// processProtectionInformation is PROCESSINFOCLASS 61: one PS_PROTECTION
	// byte (Type in the low 3 bits, Signer in the high 4). Non-zero = protected.
	processProtectionInformation = 61
)

// isProtectedProcess reports whether pid is a protected / protected-light
// process (PPL), which no caller can open for PROCESS_QUERY_INFORMATION —
// not even SYSTEM. Any failure answers false, so an unknown refusal stays
// counted as "denied" (the pessimistic side).
func isProtectedProcess(pid uint32) bool {
	var prot byte
	h, err := syswin.OpenProcess(processQueryLimitedInformation, false, pid)
	if err == nil {
		var ret uint32
		err = syswin.NtQueryInformationProcess(h, processProtectionInformation,
			unsafe.Pointer(&prot), 1, &ret)
		_ = syswin.CloseHandle(h)
	}
	// 問い合わせのどこかで失敗したら false（＝断られた側に数える）。
	return err == nil && prot != 0
}

// classifyOpenProcessErr は OpenProcess の失敗を理由に直す（Windows 版）。
//
// ★**列挙してから開くまでの間に終わったプロセスは、87
// （ERROR_INVALID_PARAMETER）を返す。** Go ではこれが fs.ErrNotExist に
// 当たらないので、共通の classifySkip に渡すと「断られた」に入る。保護
// プロセスでもないので、**「保護されていないのに開けなかったプロセス 1 件」**
// として memscan を failed にしていた（2026-11-16、1.4.45 の ENDPOINT-01 で
// 実測。SYSTEM で問い合わせると断られるのは保護プロセスの 12 件だけで、
// この 1 件は再現しなかった）。劣化アラートを誤って鳴らす。
func classifyOpenProcessErr(err error) skipReason {
	if errors.Is(err, syswin.ERROR_INVALID_PARAMETER) {
		return skipGone // もう居ない。見えていないのではない
	}
	return classifySkip(err)
}
