//go:build linux

package machineid

import (
	"fmt"
	"os"
)

// readMachineID reads systemd's machine id.
//
// `/etc/machine-id` は systemd が初回起動時に作り、以後変わらない。dbus 版は
// systemd より前からある同じ値の置き場で、/etc 側が無い環境のための控え。
func readMachineID() (string, error) {
	var last error
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		b, err := os.ReadFile(p) // #nosec G304 -- 固定のパスのみ
		if err == nil {
			return string(b), nil
		}
		last = err
	}
	return "", fmt.Errorf("machine-id を読めません: %w", last)
}
