package scheduler

import (
	"testing"
	"time"
)

// HEARTBEAT_TIMEOUT_MINUTES / HEARTBEAT_INTERVAL_MINUTES は、統合前は detection 側の
// 監視だけが読んでいた（台帳 P4-21）。api の監視が受け取り、1 未満は既定のままにする。
func TestHeartbeatMonitorWithTimings(t *testing.T) {
	m := NewHeartbeatMonitor(nil).WithTimings(10, 3)
	if m.offlineThreshold != 10*time.Minute || m.checkInterval != 3*time.Minute {
		t.Fatalf("threshold/interval = %v/%v, want 10m/3m", m.offlineThreshold, m.checkInterval)
	}
	d := NewHeartbeatMonitor(nil).WithTimings(0, -1)
	if d.offlineThreshold != 5*time.Minute || d.checkInterval != 2*time.Minute {
		t.Fatalf("未設定（0 以下）で既定から変わりました: %v/%v", d.offlineThreshold, d.checkInterval)
	}
}
