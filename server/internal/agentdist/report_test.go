package agentdist

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// #1246: api を入れ替えて起動するたびに、Seed が新しい配布物を展開し、前の
// 署名と食い違って全端末の更新が止まる。これは設計どおり（署名は人が
// オフラインで付ける）だが、ログは
//
//	INFO 配布物をイメージから配布ディレクトリへ展開しました copied=14
//	WARN エージェントは更新を受け取れません … 配布物がマニフェストの SHA-256 と一致しません
//
// と隣り合うだけで、前者が後者を生んだとはどこにも書いていなかった。運用者は
// 誰かが配布物を壊したのかと探しに行く。実際には自分のデプロイが原因で、
// やることは再署名だけである。

// captureLogs は slog の既定ハンドラを差し替え、出たログを返す。
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// 起動時と同じ順序で、製品の関数そのものを呼ぶ: 署名済みの配布ディレクトリ →
// 新しいイメージの Seed → 起動直後の観測。
func TestASeedThatBreaksTheSignatureSaysSo(t *testing.T) {
	dst := t.TempDir()
	write(t, filepath.Join(dst, "edr-agent-linux-amd64"), "OLD-BUILD")
	write(t, filepath.Join(dst, "edr-agent-windows-amd64.exe"), "WIN-BUILD")
	mf := `{"version":"1.4.2","artifacts":[` +
		`{"filename":"edr-agent-linux-amd64","sha256":"` + sha256Hex("OLD-BUILD") + `"},` +
		`{"filename":"edr-agent-windows-amd64.exe","sha256":"` + sha256Hex("WIN-BUILD") + `"}]}`
	write(t, filepath.Join(dst, "release.json"), mf)
	write(t, filepath.Join(dst, "release.json.sig"), signFor(t, mf))
	if st := CheckManifest(dst, "1.4.2"); !st.Deliverable() {
		t.Fatalf("前提: 展開前は配れる状態のはず: %s", st.Reason())
	}

	// 新しいイメージ: linux だけ中身が変わった
	src := t.TempDir()
	write(t, filepath.Join(src, "edr-agent-linux-amd64"), "NEW-BUILD")
	write(t, filepath.Join(src, "edr-agent-windows-amd64.exe"), "WIN-BUILD")

	written, err := Seed(src, dst)
	if err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if !reflect.DeepEqual(written, []string{"edr-agent-linux-amd64"}) {
		t.Fatalf("Seed が書き換えたと言うファイル = %v, want [edr-agent-linux-amd64]（中身が同じものは含めない）", written)
	}

	st := CheckManifest(dst, "1.4.2")
	logs := captureLogs(t)
	ReportDeliverability(st, dst, written)
	out := logs.String()

	if !strings.Contains(out, "level=ERROR") {
		t.Errorf("展開が食い違いを生んだのに ERROR になっていない:\n%s", out)
	}
	for _, want := range []string{"この起動での配布物の展開", "再署名", "edr-agent-linux-amd64"} {
		if !strings.Contains(out, want) {
			t.Errorf("ログに %q が無い（因果と、やることと、該当ファイルを名指しする）:\n%s", want, out)
		}
	}
	// 起動時と Watch の両方を 1 つの grep で拾えること
	if !strings.Contains(out, "エージェントは更新を受け取れません") {
		t.Errorf("運用手順の grep（エージェントは更新を受け取れません）に掛からない:\n%s", out)
	}
}

// 食い違いが展開の前からあったなら、展開のせいにしない（WARN のまま）。
func TestAMismatchTheSeedDidNotCauseIsNotBlamedOnIt(t *testing.T) {
	st := ManifestState{
		ManifestPresent: true, SignaturePresent: true, SignatureValid: true,
		ManifestVersion: "1.4.2", Advertised: "1.4.2",
		Mismatched: []string{"edr-agent-darwin-arm64"},
	}
	logs := captureLogs(t)
	ReportDeliverability(st, "/srv/downloads", []string{"edr-agent-linux-amd64"})
	out := logs.String()
	if !strings.Contains(out, "level=WARN") || strings.Contains(out, "この起動での配布物の展開") {
		t.Errorf("展開と無関係な食い違いを展開のせいにしている:\n%s", out)
	}
	if !strings.Contains(out, NotDeliverableMsg) {
		t.Errorf("WARN の文言が起動時と揃っていない:\n%s", out)
	}
}

// 配れる状態では何も出さない。
func TestADeliverableStateReportsNothing(t *testing.T) {
	st := ManifestState{
		ManifestPresent: true, SignaturePresent: true, SignatureValid: true,
		ManifestVersion: "1.4.2", Advertised: "1.4.2",
	}
	logs := captureLogs(t)
	ReportDeliverability(st, "/srv/downloads", []string{"edr-agent-linux-amd64"})
	if logs.Len() != 0 {
		t.Errorf("配れるのにログが出た:\n%s", logs.String())
	}
}

func TestBrokenBySeedIsTheSortedIntersection(t *testing.T) {
	st := ManifestState{
		ManifestPresent: true, SignaturePresent: true, SignatureValid: true,
		ManifestVersion: "1.4.2", Advertised: "1.4.2",
		Mismatched: []string{"c", "a", "x"},
	}
	got := BrokenBySeed(st, []string{"a", "b", "c"})
	if !reflect.DeepEqual(got, []string{"a", "c"}) {
		t.Errorf("BrokenBySeed = %v, want [a c]", got)
	}
	if got := BrokenBySeed(st, nil); got != nil {
		t.Errorf("書き換えが無いのに %v", got)
	}
}

// 配れない主因が展開で生じ得ないもの（署名が無い・無効・マニフェストが無い・
// 版が空）なら、Mismatched が書き換えと重なっても展開のせいにしない。
// CheckManifest はこれらのときも照合を最後までやり Mismatched を埋める。
// 版の食い違いは、イメージの入れ替えで中身と同時に起きるので名指しする。
func TestBrokenBySeedOnlyBlamesWhatASeedCanCause(t *testing.T) {
	ok := ManifestState{
		ManifestPresent: true, SignaturePresent: true, SignatureValid: true,
		ManifestVersion: "1.4.2", Advertised: "1.4.2",
		Mismatched: []string{"edr-agent-linux-amd64"},
	}
	written := []string{"edr-agent-linux-amd64"}
	for _, tc := range []struct {
		name  string
		edit  func(*ManifestState)
		blame bool
	}{
		{"中身の食い違い", func(*ManifestState) {}, true},
		{"版の食い違い（新しいイメージ）", func(s *ManifestState) { s.Advertised = "1.5.0" }, true},
		{"署名が無い", func(s *ManifestState) { s.SignaturePresent = false }, false},
		{"署名が無効", func(s *ManifestState) { s.SignatureValid = false; s.SignatureError = "bad" }, false},
		{"マニフェストが無い", func(s *ManifestState) { s.ManifestPresent = false }, false},
		{"版が空", func(s *ManifestState) { s.Advertised = "" }, false},
		{"読めない", func(s *ManifestState) { s.ReadError = "permission denied" }, false},
		{"配布物が欠けている", func(s *ManifestState) { s.Missing = []string{"edr-agent-darwin-arm64"} }, false},
	} {
		st := ok
		tc.edit(&st)
		got := BrokenBySeed(st, written)
		if (len(got) > 0) != tc.blame {
			t.Errorf("%s (cause=%s): BrokenBySeed = %v, 名指しすべき=%v", tc.name, st.Cause(), got, tc.blame)
		}

		logs := captureLogs(t)
		ReportDeliverability(st, "/srv/downloads", written)
		out := logs.String()
		if blamed := strings.Contains(out, "この起動での配布物の展開"); blamed != tc.blame {
			t.Errorf("%s: ログが展開を名指ししたか=%v, want %v:\n%s", tc.name, blamed, tc.blame, out)
		}
		if !tc.blame && !strings.Contains(out, st.Reason()) {
			t.Errorf("%s: 本当の理由 %q がログに無い:\n%s", tc.name, st.Reason(), out)
		}
	}
}

// 上の表は手で作った状態を渡す。こちらは起動時と同じ順序で製品の関数を通し、
// 「CheckManifest は署名が無くても・無効でも Mismatched を埋める」という
// この判定の前提ごと固定する（#1247 のレビューで実測した場面）。
func TestTheSeedIsBlamedOnlyForWhatItCausedEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sig       string // "" = 置かない, "valid", "garbage"
		advertise string
		cause     string
		blame     bool
	}{
		{"署名なしの配布ディレクトリへ展開", "", "1.4.2", FaultSignatureMissing, false},
		{"無効な署名の配布ディレクトリへ展開", "garbage", "1.4.2", FaultSignatureInvalid, false},
		{"同じ版で作り直したイメージ", "valid", "1.4.2", FaultArtifactsMismatched, true},
		{"新しい版のイメージ", "valid", "1.5.0", FaultVersionMismatch, true},
	} {
		dst := t.TempDir()
		write(t, filepath.Join(dst, "edr-agent-linux-amd64"), "OLD-BUILD")
		mf := `{"version":"1.4.2","artifacts":[` +
			`{"filename":"edr-agent-linux-amd64","sha256":"` + sha256Hex("OLD-BUILD") + `"}]}`
		write(t, filepath.Join(dst, "release.json"), mf)
		switch tc.sig {
		case "valid":
			write(t, filepath.Join(dst, "release.json.sig"), signFor(t, mf))
		case "garbage":
			write(t, filepath.Join(dst, "release.json.sig"), "not-a-signature")
		}

		src := t.TempDir()
		write(t, filepath.Join(src, "edr-agent-linux-amd64"), "NEW-BUILD")
		written, err := Seed(src, dst)
		if err != nil {
			t.Fatalf("%s: Seed: %v", tc.name, err)
		}

		st := CheckManifest(dst, tc.advertise)
		if st.Cause() != tc.cause {
			t.Fatalf("%s: 前提: cause = %s, want %s", tc.name, st.Cause(), tc.cause)
		}
		if len(st.Mismatched) == 0 {
			t.Fatalf("%s: 前提: CheckManifest が Mismatched を埋めていない（この判定の前提が崩れた）", tc.name)
		}

		logs := captureLogs(t)
		ReportDeliverability(st, dst, written)
		out := logs.String()
		if blamed := strings.Contains(out, "この起動での配布物の展開"); blamed != tc.blame {
			t.Errorf("%s: 展開を名指ししたか=%v, want %v:\n%s", tc.name, blamed, tc.blame, out)
		}
		if !tc.blame && (!strings.Contains(out, "level=WARN") || !strings.Contains(out, st.Reason())) {
			t.Errorf("%s: 本当の理由を WARN で出していない:\n%s", tc.name, out)
		}
	}
}
