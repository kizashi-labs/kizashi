package main

import (
	"testing"

	v1 "github.com/edr-platform/proto/agent/v1"
)

// コレクタが返す操作名が、すべて proto の値に対応していること。
//
// **"access" が対応表に無く、既定の UNSPECIFIED に落ちていました。**
// `file_collector_linux.go` は /etc/shadow などに IN_ACCESS 監視を張り、
// `inotifyMaskToAction` が "access" を返します。その値がここで捨てられて
// いたので、機微ファイルの読み取り監査 (T1003.008 / T1087.001 / T1552.004)
// の信号は、**対応表に無いだけの操作と区別が付かない形**でサーバに届いて
// いました。受け取る側は「読み取りかどうか」を判定できません。
func TestFileActionCoversEveryCollectorAction(t *testing.T) {
	// inotifyMaskToAction が返しうる値（file_collector_linux.go）と、
	// 他プラットフォームのコレクタが使う値。
	cases := map[string]v1.FileEvent_FileAction{
		"create":  v1.FileEvent_FILE_ACTION_CREATE,
		"modify":  v1.FileEvent_FILE_ACTION_MODIFY,
		"delete":  v1.FileEvent_FILE_ACTION_DELETE,
		"rename":  v1.FileEvent_FILE_ACTION_RENAME,
		"execute": v1.FileEvent_FILE_ACTION_EXECUTE,
		"access":  v1.FileEvent_FILE_ACTION_ACCESS,
	}
	for in, want := range cases {
		if got := fileAction(in); got != want {
			t.Errorf("fileAction(%q) = %v, want %v", in, got, want)
		}
	}

	// 知らない操作は UNSPECIFIED のままでよい（推測しない）。
	if got := fileAction("attrib"); got != v1.FileEvent_FILE_ACTION_UNSPECIFIED {
		t.Errorf("fileAction(\"attrib\") = %v, want UNSPECIFIED", got)
	}
}
