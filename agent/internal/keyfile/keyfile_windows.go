//go:build windows

package keyfile

import (
	"crypto/rand"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// keySecurityDescriptor returns keySDDL, plus full control for this process's
// user when the process is not elevated. The agent service runs as SYSTEM,
// so in production the key carries exactly SYSTEM and Administrators. A
// non-elevated run (a developer's shell, `go test`) would otherwise write a
// key it cannot read back: a non-elevated token has Administrators as
// deny-only, and the owner is implicitly granted only READ_CONTROL/WRITE_DAC.
func keySecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	sddl := keySDDL
	if !elevated() {
		u, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return nil, fmt.Errorf("current user: %w", err)
		}
		if !isAgentPrincipal(u.User.Sid) {
			sddl += "(A;;FA;;;" + u.User.Sid.String() + ")"
		}
	}
	return windows.SecurityDescriptorFromString(sddl)
}

// elevated reports whether this process runs with a full (UAC-elevated)
// token. The agent service, running as SYSTEM, always does.
func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func isAgentPrincipal(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// createPrivate creates a new, empty file in dir whose DACL is set by
// CreateFile itself (keySecurityDescriptor), so there is no moment at which
// the file carries the directory's inherited ACL. Setting the DACL after
// os.CreateTemp would leave that moment, and a handle opened in it keeps its
// access after the DACL changes. The file is opened without sharing, so no
// one else can open it while the key is written.
func createPrivate(dir, prefix string) (*os.File, error) {
	sd, err := keySecurityDescriptor()
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	for try := 0; ; try++ {
		name := filepath.Join(dir, prefix+rand.Text())
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa,
			windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err == windows.ERROR_FILE_EXISTS && try < 100 {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "createfile", Path: name, Err: err}
		}
		return os.NewFile(uintptr(h), name), nil
	}
}

// restrict replaces the DACL of the file at path with keySDDL, protected.
// The same call copyPermissions (internal/enrollment) makes for agent.toml.
func restrict(path string) error {
	sd, err := windows.SecurityDescriptorFromString(keySDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

// inspect reports whether the DACL of the file at path is protected, and who
// other than SYSTEM and Administrators it allows in (any access at all).
func inspect(path string) (protected bool, others []string, err error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, nil, err
	}
	control, _, err := sd.Control()
	if err != nil {
		return false, nil, err
	}
	protected = control&windows.SE_DACL_PROTECTED != 0
	dacl, _, err := sd.DACL()
	if err != nil {
		return false, nil, err
	}
	if dacl == nil {
		// A NULL DACL grants everyone everything.
		return protected, []string{"Everyone (NULL DACL)"}, nil
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, nil, err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !isAgentPrincipal(sid) {
				others = append(others, sidName(sid))
			}
		default:
			// Object/callback/audit ACEs never belong on a key file; name the
			// type rather than guess at its layout.
			others = append(others, fmt.Sprintf("ACE type %d", ace.Header.AceType))
		}
	}
	return protected, others, nil
}

func sidName(sid *windows.SID) string {
	if acct, dom, _, err := sid.LookupAccount(""); err == nil {
		if dom != "" {
			acct = dom + `\` + acct
		}
		return acct + " (" + sid.String() + ")"
	}
	return sid.String()
}

// auditOS narrows the DACL of an existing key that others can read, or that
// still inherits from its directory.
//
// **絞る（警告だけで済ませない）。** 鍵が読めると、その端末になりすまして
// 取り込み口に接続できる。広い ACL は Windows では「何もしなければそうなる」
// 既定の結果で（ディレクトリの継承）、誰かが意図して付けたものではない。
// エージェントは SYSTEM で動くので、SYSTEM と Administrators に絞っても自分は
// 読める。昇格していない実行（手元の確認など）は、絞ると自分が読めなくなるので
// 警告だけにする。
func auditOS(path string, _ os.FileInfo) error {
	protected, others, err := inspect(path)
	if err != nil {
		return fmt.Errorf("秘密鍵のアクセス権を確かめられません: %w", err)
	}
	if protected && len(others) == 0 {
		return nil
	}
	broad := fmt.Sprintf("SYSTEM と Administrators 以外: [%s]、ディレクトリから継承: %v",
		strings.Join(others, ", "), !protected)
	if !elevated() {
		return fmt.Errorf("秘密鍵を SYSTEM と Administrators 以外も読めます（%s）。昇格していないので絞りません", broad)
	}
	if err := restrict(path); err != nil {
		return fmt.Errorf("秘密鍵を SYSTEM と Administrators 以外も読めますが（%s）、絞れませんでした: %w", broad, err)
	}
	slog.Warn("秘密鍵のアクセス権が広かったので、SYSTEM と Administrators だけに絞りました",
		"path", path, "removed", others, "inherited", !protected)
	return nil
}
