package main

import (
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/enrollment"
)

// 裏の再試行で登録が通り設定が書き換わったら、再起動を要求すること。
// しないと古い ID のまま名乗り続け、PermissionDenied が永久に続く。
func TestBackgroundEnrollmentRestartsOnConfigChange(t *testing.T) {
	cases := []struct {
		name string
		r    enrollment.Result
		want bool
	}{
		{"id changed", enrollment.Result{Outcome: enrollment.Enrolled, AgentID: "b", IDChanged: true, ConfigChanged: true}, true},
		{"client cert newly wired", enrollment.Result{Outcome: enrollment.Enrolled, AgentID: "a", ConfigChanged: true}, true},
		{"already enrolled, config rewritten", enrollment.Result{Outcome: enrollment.AlreadyEnrolled, AgentID: "a", ConfigChanged: true}, true},
		{"nothing to reload", enrollment.Result{Outcome: enrollment.Enrolled, AgentID: "a"}, false},
		{"ctx ended", enrollment.Result{}, false},
	}
	for _, c := range cases {
		called := false
		got := handleBackgroundEnrollment(c.r, func() { called = true })
		if got != c.want || called != c.want {
			t.Errorf("%s: restarted = %v (called %v), want %v", c.name, got, called, c.want)
		}
	}
}

// main が裏の再試行の結果を handleBackgroundEnrollment に渡し、再起動を
// 通常の停止経路（cancel）で行っていること。
func TestBackgroundEnrollmentIsWiredToRestart(t *testing.T) {
	src := readMainSource(t)
	if !strings.Contains(src, "handleBackgroundEnrollment(enrollment.RetryUntilEnrolled(ctx, attempt), restartForNewConfig)") {
		t.Error("main.go が裏の再試行の結果を handleBackgroundEnrollment に渡していません。設定が変わっても再起動されません")
	}
	i := strings.Index(src, "restartForNewConfig := func() {")
	if i < 0 {
		t.Fatal("restartForNewConfig が見つかりません")
	}
	body := src[i:]
	if end := strings.Index(body, "\n\t\t\t}\n"); end > 0 {
		body = body[:end]
	}
	for _, want := range []string{"cancel()", "updateShutdownGrace"} {
		if !strings.Contains(body, want) {
			t.Errorf("restartForNewConfig に %s がありません（更新経路と同じ、通常停止＋上限付きの強制終了で再起動すること）", want)
		}
	}
}
