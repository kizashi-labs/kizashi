//go:build darwin

package machineid

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// readMachineID reads IOPlatformUUID via ioreg.
//
// macOS には読み取り専用のファイルが無いので、OS の道具に聞く。**時間を切る** ——
// 登録の経路なので、ioreg が返らないときに無期限に待たせない。
func readMachineID() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/ioreg",
		"-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return "", fmt.Errorf("ioreg を実行できません: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, "IOPlatformUUID") {
			continue
		}
		if i := strings.Index(line, "= "); i >= 0 {
			return strings.Trim(strings.TrimSpace(line[i+2:]), `"`), nil
		}
	}
	return "", fmt.Errorf("ioreg の出力に IOPlatformUUID がありません")
}
