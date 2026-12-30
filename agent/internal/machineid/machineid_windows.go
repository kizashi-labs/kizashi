//go:build windows

package machineid

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// readMachineID reads the MachineGuid the OS writes at install time.
//
// ★**sysprep を通していないクローンでは一致する。** だからこの値で ID を
// 統合してはいけない（P4-36）。世代を繋ぐ印として使う。
func readMachineID() (string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", fmt.Errorf("レジストリの Cryptography キーを開けません: %w", err)
	}
	defer func() { _ = k.Close() }()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return "", fmt.Errorf("MachineGuid を読めません: %w", err)
	}
	return v, nil
}
