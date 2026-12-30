//go:build !linux && !darwin && !windows

package agentlock

// ProcessImage はこの OS では答えられない。出荷対象は linux/windows/darwin だけ
// なので、ここに来るのは開発用のビルドに限られる。
func ProcessImage(pid int) (string, error) {
	return "", ErrImageUnavailable
}
