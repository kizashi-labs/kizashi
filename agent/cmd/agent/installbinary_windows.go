//go:build windows

package main

import (
	"errors"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/edr-platform/agent/internal/installbinary"
)

// newInstallBinarySystem は SCM（sc.exe と同じ操作）と DACL の写し
// （icacls と同じ操作）を組む。外部コマンドは呼ばない —— 出力の言語が
// 端末の表示言語で変わり、解釈が壊れるため。
func newInstallBinarySystem() (*installBinarySystem, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil, errors.New("管理者として実行してください（管理者の PowerShell から edr-agent.exe install-binary …）")
	}
	// ログは日本語（UTF-8）。コンソールの既定のコードページ（932 など）の
	// ままだと文字化けして、何が起きたか読めない。
	_ = windows.SetConsoleOutputCP(cpUTF8)
	return &installBinarySystem{
		service: scmService{stopTimeout: 60 * time.Second},
		prepare: copyDACL,
		show:    scmShow,
	}, nil
}

const cpUTF8 = 65001

type scmService struct {
	stopTimeout time.Duration
}

func openService(name string) (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, fmt.Errorf("SCM へ接続できません: %w", err)
	}
	s, err := m.OpenService(name)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, fmt.Errorf("サービス %s を開けません: %w", name, err)
	}
	return m, s, nil
}

func (scmService) IsActive(name string) (bool, error) {
	m, s, err := openService(name)
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return false, fmt.Errorf("サービス %s の状態を読めません: %w", name, err)
	}
	return isActiveState(st.State), nil
}

// isActiveState は「止めないと実体を入れ替えられない」状態かを答える。
// **Stopped 以外はすべて。** 一時停止中（Paused）や停止途中（StopPending）でも
// プロセスは生きていて、実行ファイルを掴んでいる。
func isActiveState(st svc.State) bool {
	return st != svc.Stopped
}

// Stop は止める要求を出し、Stopped になるまで待つ。
// **要求が通っただけでは止まっていない**（sc stop は待たずに戻る）。
func (c scmService) Stop(name string) error {
	m, s, err := openService(name)
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	// 停止途中・起動途中のサービスは停止要求を受け付けない
	// （ERROR_SERVICE_CANNOT_ACCEPT_CTRL）。その場合も Stopped になるまで待つ。
	if _, err := s.Control(svc.Stop); err != nil &&
		!errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) &&
		!errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
		return fmt.Errorf("サービス %s を止められません: %w", name, err)
	}
	deadline := time.Now().Add(c.stopTimeout)
	for {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("サービス %s の状態を読めません: %w", name, err)
		}
		if st.State == svc.Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("サービス %s が %s 以内に止まりませんでした（状態 %d）", name, c.stopTimeout, st.State)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (scmService) Start(name string) error {
	m, s, err := openService(name)
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("サービス %s を起動できません: %w", name, err)
	}
	return nil
}

// scmShow はサービスの登録内容を読む。無いサービスは「読み込まれていない」として返す
// （systemd の LoadState=not-found と同じ扱い）。
func scmShow(name string) (installbinary.UnitInfo, error) {
	m, err := mgr.Connect()
	if err != nil {
		return installbinary.UnitInfo{}, fmt.Errorf("SCM へ接続できません: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return installbinary.UnitInfo{Name: name}, nil
	}
	if err != nil {
		return installbinary.UnitInfo{}, fmt.Errorf("サービス %s を開けません: %w", name, err)
	}
	defer s.Close()
	bin, err := binaryPathName(s.Handle)
	if err != nil {
		return installbinary.UnitInfo{}, fmt.Errorf("サービス %s の設定を読めません: %w", name, err)
	}
	st, err := s.Query()
	if err != nil {
		return installbinary.UnitInfo{}, fmt.Errorf("サービス %s の状態を読めません: %w", name, err)
	}
	return unitFromService(name, bin, st.State)
}

// binaryPathName は QueryServiceConfig だけで起動コマンドを読む。
//
// mgr.Service.Config() は説明文・遅延起動・SID 種別なども QueryServiceConfig2 で
// 読みにいき、そのどれかを答えない SCM（wine で実測: "Invalid level"）では
// 全体が失敗する。ここで要るのは起動コマンドだけなので、それ以外に依存しない。
func binaryPathName(h windows.Handle) (string, error) {
	var need uint32
	err := windows.QueryServiceConfig(h, nil, 0, &need)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return "", err
	}
	if need == 0 {
		return "", errors.New("QueryServiceConfig が必要な大きさを返しませんでした")
	}
	// QUERY_SERVICE_CONFIG はポインタを含むので、8 バイト境界に置く。
	buf := make([]uint64, (need+7)/8)
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0])) // #nosec G103 -- QueryServiceConfig は呼び出し側の確保した領域に書く（x/sys/windows/svc/mgr と同じ作法）
	if err := windows.QueryServiceConfig(h, cfg, uint32(len(buf)*8), &need); err != nil {
		return "", err
	}
	return windows.UTF16PtrToString(cfg.BinaryPathName), nil
}

// unitFromService は BinaryPathName（sc qc の BINARY_PATH_NAME）を argv に分ける。
// 空白を含むパス（C:\Program Files\EDR Agent\…）は引用符で囲まれて登録されている。
func unitFromService(name, binaryPathName string, st svc.State) (installbinary.UnitInfo, error) {
	argv, err := windows.DecomposeCommandLine(binaryPathName)
	if err != nil {
		return installbinary.UnitInfo{}, fmt.Errorf("サービス %s の起動コマンドを読めません (%q): %w", name, binaryPathName, err)
	}
	return installbinary.UnitInfo{Name: name, Loaded: true, Active: isActiveState(st), Argv: argv}, nil
}

// copyDACL は original の明示的な DACL（保護されているかどうかを含む）を
// staged に移す。icacls の /save と /restore に当たる。
//
// 写しは入れ替え先のディレクトリで作るので、そこから継承する権限しか持たない。
// 元の実体に明示的な権限（インストーラが絞ったもの）が付いていれば、
// 入れ替えでそれが消える。**継承した ACE は移さない** —— 移すと明示的な
// ACE に化け、以後ディレクトリの権限を直しても追随しなくなる。継承分は
// staged がディレクトリから受け取る（保護されていなければ）。
//
// 所有者は移さない。SYSTEM や TrustedInstaller を所有者にするには
// SeRestorePrivilege が要り、管理者のトークンでも既定では無効である。
// 権限を決めるのは DACL で、所有者は実行した管理者（Administrators）になる。
func copyDACL(staged, original string) error {
	sd, err := windows.GetNamedSecurityInfo(original, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s の権限を読めません: %w", original, err)
	}
	sddl, protected, err := explicitDACL(sd.String())
	if err != nil {
		return fmt.Errorf("%s の権限を解釈できません: %w", original, err)
	}
	explicit, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("権限 %q を組み立てられません: %w", sddl, err)
	}
	dacl, _, err := explicit.DACL()
	if err != nil {
		return fmt.Errorf("権限 %q の DACL を読めません: %w", sddl, err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if protected {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(staged, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("%s へ権限を移せません: %w", staged, err)
	}
	return nil
}
