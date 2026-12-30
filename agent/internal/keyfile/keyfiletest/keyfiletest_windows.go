//go:build windows

package keyfiletest

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// UsersReadableDir returns a temporary directory whose ACL lets BUILTIN\Users
// read every file created in it, by inheritance: what C:\ gives a folder made
// by hand, such as the C:\edr-certs of the 2026-09-29 incident. The test's own
// user keeps full control so the test can work in it.
//
// It first proves the setup: a file written the ordinary way there must carry
// an inherited Users ACE, or the tests built on it would pass for nothing.
func UsersReadableDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	MakeUsersReadable(t, dir)
	return dir
}

// MakeUsersReadable gives an existing directory the ACL UsersReadableDir
// describes. SetNamedSecurityInfo propagates it to the files already there,
// so a key the test placed before the call becomes Users-readable too.
func MakeUsersReadable(t *testing.T, dir string) {
	t.Helper()
	me := currentUser(t)
	sd, err := windows.SecurityDescriptorFromString(
		"D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me.String() + ")(A;OICI;FR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}

	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var usersInherited bool
	for _, a := range aces(t, probe) {
		if a.sid.IsWellKnown(windows.WinBuiltinUsersSid) && a.flags&windows.INHERITED_ACE != 0 {
			usersInherited = true
		}
	}
	if !usersInherited {
		t.Fatalf("前提が崩れています: %s に 0600 で書いたファイルが Users の継承 ACE を持ちません", dir)
	}
	_ = os.Remove(probe)
}

// AssertPrivate fails the test unless the file at path has a protected DACL
// (no inheritance from its directory), no inherited ACE, and allows in no one
// but SYSTEM, Administrators and, for a non-elevated test run, the test's own
// user (keyfile adds it so such a run can read back the key it wrote).
func AssertPrivate(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("%s の DACL が継承を切っていません（SDDL %s）", path, sd.String())
	}
	me := currentUser(t)
	elevated := windows.GetCurrentProcessToken().IsElevated()
	for _, a := range aces(t, path) {
		if a.flags&windows.INHERITED_ACE != 0 {
			t.Errorf("%s に継承した ACE があります: %s（SDDL %s）", path, a.sid, sd.String())
		}
		if a.typ != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		switch {
		case a.sid.IsWellKnown(windows.WinLocalSystemSid),
			a.sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
		case !elevated && windows.EqualSid(a.sid, me):
		default:
			t.Errorf("%s を SYSTEM と Administrators 以外が読めます: %s（SDDL %s）", path, a.sid, sd.String())
		}
	}
}

type ace struct {
	typ   byte
	flags byte
	sid   *windows.SID
}

func aces(t *testing.T, path string) []ace {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if dacl == nil {
		t.Fatalf("%s の DACL が NULL です（誰でも読める）", path)
	}
	var out []ace
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &a); err != nil {
			t.Fatal(err)
		}
		sid, err := (*windows.SID)(unsafe.Pointer(&a.SidStart)).Copy()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ace{typ: a.Header.AceType, flags: a.Header.AceFlags, sid: sid})
	}
	return out
}

func currentUser(t *testing.T) *windows.SID {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid, err := u.User.Sid.Copy()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}
