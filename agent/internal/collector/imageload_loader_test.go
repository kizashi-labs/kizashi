package collector

import (
	"testing"
	"time"
)

const (
	realMpCmdRun = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpCmdRun.exe`
	otherExe     = `C:\Windows\System32\svchost.exe`
)

func TestFillLoaderImage(t *testing.T) {
	cases := []struct {
		name             string
		direct, cached   string
		wantPath, wantPN string
	}{
		// 2026-11-23 の ENDPOINT-02: プロセスに聞けばフルパスが返る。以前はここで名前だけにして捨てていた
		{"生きているプロセス", realMpCmdRun, "", realMpCmdRun, "MpCmdRun.exe"},
		{"聞いた値を覚えた値より先に", realMpCmdRun, otherExe, realMpCmdRun, "MpCmdRun.exe"},
		{"もう終わっていれば開始時に覚えた実体", "", realMpCmdRun, realMpCmdRun, "MpCmdRun.exe"},
		// 名前だけの値は実体として受けない（Image に入ると Image|startswith の除外がまた空振りする）
		{"覚えた値が名前だけ", "", "MpCmdRun.exe", "", ""},
		{"聞いた値が名前だけ", "MpCmdRun.exe", "", "", "MpCmdRun.exe"},
		{"どちらも無い", "", "", "", ""},
	}
	for _, c := range cases {
		evt := &ImageLoadEvent{PID: 5440}
		FillLoaderImage(evt, c.direct, c.cached)
		if evt.ProcessImagePath != c.wantPath || evt.ProcessName != c.wantPN {
			t.Errorf("%s: (ProcessImagePath, ProcessName) = (%q, %q), want (%q, %q)",
				c.name, evt.ProcessImagePath, evt.ProcessName, c.wantPath, c.wantPN)
		}
	}

	// 既に入っている値は上書きしない。
	evt := &ImageLoadEvent{ProcessName: "x.exe", ProcessImagePath: `C:\a\x.exe`}
	FillLoaderImage(evt, realMpCmdRun, "")
	if evt.ProcessName != "x.exe" || evt.ProcessImagePath != `C:\a\x.exe` {
		t.Errorf("既存の値を上書きした: %+v", evt)
	}
	FillLoaderImage(nil, realMpCmdRun, "") // panic しない
}

// PID の使い回し: 読み込みを観測した時刻より後に始まったプロセスの実体は、その読み込みの
// 主ではない（#2096 の Codex の指摘）。開始時刻が分からないものも受けない。
func TestLoaderCandidate(t *testing.T) {
	loaded := time.Date(2026, 11, 23, 22, 21, 33, 0, time.UTC)
	before := loaded.Add(-10 * time.Minute)
	after := loaded.Add(2 * time.Second) // 署名検証を待つ間に PID が使い回された
	cases := []struct {
		name    string
		started time.Time
		want    string
	}{
		{"読み込みより前に始まっていた", before, realMpCmdRun},
		{"読み込みと同時刻", loaded, realMpCmdRun},
		{"読み込みの後に始まった（使い回し）", after, ""},
		{"開始時刻が分からない", time.Time{}, ""},
	}
	for _, c := range cases {
		if got := LoaderCandidate(realMpCmdRun, c.started, loaded); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if LoaderCandidate(realMpCmdRun, before, time.Time{}) != "" {
		t.Error("観測時刻が分からないのに受けた")
	}
	if LoaderCandidate("", before, loaded) != "" {
		t.Error("空の実体を返した")
	}
}
