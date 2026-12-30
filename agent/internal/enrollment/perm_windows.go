//go:build windows

package enrollment

import (
	"golang.org/x/sys/windows"
)

// copyPermissions gives dst src's DACL, keeping it protected (not inheriting
// from the directory) when src's was. install.ps1 sets agent.toml's ACL to
// SYSTEM and Administrators only with inheritance off; a file created in the
// directory would otherwise carry the directory's inherited ACL instead.
func copyPermissions(src, dst string) error {
	sd, err := windows.GetNamedSecurityInfo(src, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(dst, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil)
}
