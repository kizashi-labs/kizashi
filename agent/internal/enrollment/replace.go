package enrollment

import (
	"os"
	"path/filepath"
)

// replaceFile replaces path with data atomically, keeping path's permissions.
//
// writeFileAtomic gives the new file a fixed mode, which is right for files
// this package creates (the key, the certificate) but not for agent.toml: the
// installer set its permissions (install.ps1 an explicit ACL of SYSTEM and
// Administrators only, install.sh root:edr-agent 0640) and a rename would
// swap them for the directory's defaults. So the temporary file gets path's
// permissions copied onto it (copyPermissions, per OS) before the rename.
// If they cannot be copied, path is left untouched.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		return fail(err)
	}
	if err := copyPermissions(path, tmpPath); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fail(err)
	}
	return nil
}
