package main

import (
	"os"
	"regexp"
	"testing"
)

// ★**ファイル監視を切った構成で、ファイル実行主体の記録を止めていること。**
//
// Windows の ETW はホスト上の全ファイル作成を「実行主体の控え」の棚に入れる。
// 控えを引き当てるのはファイル収集器で、監視ルートを設定するのもその Start。
// `file_monitoring = false` では Start が呼ばれず、ルート未設定は「全部控える」に
// 倒れるので、**誰も読まない棚に毎秒数百〜数千件を控え続けていた。**
//
// 止める口（platform/windows の DisableFileActorRecording）の試験は Windows の
// ランナーでしか走らないが、**ここで呼ばなくなっても、あちらは緑のまま**になる。
// この配線だけは OS を問わずここで留める。
func TestFileActorIsDisabledWhenFileMonitoringIsOff(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	src := string(b)

	// 前提: ファイル収集器をこの条件で始めていること。条件の書き方が変わったなら、
	// 下の「始めない側」の条件も一緒に見直すこと。
	if !regexp.MustCompile(`if cfg\.Collection\.FileMonitoring && fileCollector != nil \{`).MatchString(src) {
		t.Fatal("premise broken: ファイル収集器を始める条件が見つかりません")
	}
	// 始めない側で記録を止めていること。
	want := regexp.MustCompile(
		`if !cfg\.Collection\.FileMonitoring \|\| fileCollector == nil \{[^}]*disablePlatformFileActor\(\)`)
	if !want.MatchString(src) {
		t.Fatal("ファイル監視を始めないときに disablePlatformFileActor() を呼んでいません。" +
			"**Windows で、誰も読まない棚にホスト上の全ファイル作成が積まれます**")
	}
}
