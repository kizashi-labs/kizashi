//go:build !linux && !darwin && !windows

package supervision

import "errors"

func parentName(int) (string, error) {
	return "", errors.New("この OS では親プロセスを調べられません")
}
