//go:build !windows

package wdrevive

import (
	"context"
	"time"
)

// waitForExit is not implemented outside Windows.
//
// **Linux / macOS をここで扱わないのは、意図的に狭くしているからである。**
// #1233 は Windows の SCM の復旧が最大 60 秒遅い話で（「3 回で尽きる」は
// #1248 が実機で反証した）、systemd と launchd は別の形で見放す
// （`StartLimitBurst` など）。同じ穴が
// あるかは測っていないので、**測っていないものを塞いだことにしない。**
// 必要になったら、そちらはそちらで実測してから足す。
func waitForExit(context.Context, int) error { return ErrUnsupported }

// startService is not implemented outside Windows.
func startService(string) error { return ErrUnsupported }

// processStartTime is not implemented outside Windows.
func processStartTime(int) (time.Time, error) { return time.Time{}, ErrUnsupported }
