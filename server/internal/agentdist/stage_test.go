package agentdist

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/updater"
)

// ─── ビルドと配布を分ける（Place） ──────────────────────────────────────
//
// api を作り直すと、以前は Seed が配布中のファイルを上書きし、前の署名と
// 食い違って **再署名するまで全端末の自動更新が止まりました**
// （2026-09-10 に 2 回・計 7 時間、2026-10-05 18:54Z に 1 回）。
// 署名は人がオフラインの鍵で付けるので、「作り直したら直ちに再署名」は
// 共有の検証 EC2 では守られ続けません。

// signDir は dir を releasegen と同じ手順で一覧にし、テスト鍵で署名する。
func signDir(t *testing.T, dir, version string) {
	t.Helper()
	m, err := updater.BuildReleaseManifest(dir, version, "", time.Now())
	if err != nil {
		t.Fatalf("一覧を作れません: %v", err)
	}
	raw, err := updater.MarshalReleaseManifest(m)
	if err != nil {
		t.Fatalf("一覧を書けません: %v", err)
	}
	write(t, filepath.Join(dir, updater.ReleaseManifestName), string(raw))
	write(t, filepath.Join(dir, updater.ReleaseManifestSigName), signFor(t, string(raw)))
}

// servedSigned は版 version を署名済みで配っている配布ディレクトリを作る。
func servedSigned(t *testing.T, version string, files map[string]string) string {
	t.Helper()
	dst := t.TempDir()
	for n, body := range files {
		write(t, filepath.Join(dst, n), body)
	}
	signDir(t, dst, version)
	if st := CheckManifest(dst, version); !st.Deliverable() {
		t.Fatalf("前提: 配れる状態のはず: %s", st.Reason())
	}
	return dst
}

func image(t *testing.T, files map[string]string) string {
	t.Helper()
	src := t.TempDir()
	for n, body := range files {
		write(t, filepath.Join(src, n), body)
	}
	return src
}

// **作り直しても、配れている署名済みの一式に触れないこと。** これがこの変更の目的。
//
// 配布ディレクトリは 1 バイトも変わらず、端末は前の署名済みの版を受け取り続け、
// 提示する版もその版に据え置かれる。作り直した配布物は署名待ちの置き場に出る。
func TestRebuildDoesNotTouchTheSignedSetBeingServed(t *testing.T) {
	dst := servedSigned(t, "1.4.22", map[string]string{
		"edr-agent-linux-amd64":       "AGENT-1.4.22",
		"edr-agent-windows-amd64.exe": "WIN-1.4.22",
	})
	manifestBefore := read(t, filepath.Join(dst, "release.json"))
	src := image(t, map[string]string{
		"edr-agent-linux-amd64":       "AGENT-1.4.23",
		"edr-agent-windows-amd64.exe": "WIN-1.4.23",
	})

	p, err := Place(src, dst, "1.4.23")
	if err != nil {
		t.Fatalf("Place: %v", err)
	}
	if p.Mode != PlaceHeld {
		t.Fatalf("Mode = %q, want %q", p.Mode, PlaceHeld)
	}
	if len(p.Written) != 0 {
		t.Errorf("配布ディレクトリを書き換えました: %v", p.Written)
	}
	if got := read(t, filepath.Join(dst, "edr-agent-linux-amd64")); got != "AGENT-1.4.22" {
		t.Errorf("配布中のバイナリが書き換えられました: %q", got)
	}
	if got := read(t, filepath.Join(dst, "release.json")); got != manifestBefore {
		t.Error("配布中の release.json が書き換えられました")
	}
	if p.HeldVersion != "1.4.22" {
		t.Errorf("HeldVersion = %q, want 1.4.22（提示する版を署名済みの版に据え置く）", p.HeldVersion)
	}
	// 据え置いた版を提示すれば、端末は今までどおり受け取れる。
	st := CheckManifest(dst, p.HeldVersion)
	if !st.Deliverable() {
		t.Errorf("作り直したあと配れなくなりました: %s", st.Reason())
	}

	// 作り直した中身は署名待ちの置き場にある。
	if got := read(t, filepath.Join(dst, StagedDirName, "1.4.23", "edr-agent-linux-amd64")); got != "AGENT-1.4.23" {
		t.Errorf("署名待ちの置き場に新しい配布物がありません: %q", got)
	}
	if st.Staged == nil || st.Staged.State != StagedAwaitingSignature || st.Staged.Version != "1.4.23" {
		t.Errorf("署名待ちが見えていません: %+v", st.Staged)
	}
}

// **署名した一式は、次の起動で配布ディレクトリへ入れ替わること。**
//
// 署名する人は `.staged/<版>/` で releasegen を回し、release.json と .sig を
// そこへ戻して api を再起動する。入れ替わったあとはビルド版を提示して配れる。
func TestSignedStagedSetIsPromotedOnRestart(t *testing.T) {
	dst := servedSigned(t, "1.4.22", map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.22"})
	src := image(t, map[string]string{
		"edr-agent-linux-amd64":        "AGENT-1.4.23",
		"edr-agent-linux-amd64.sha256": "sum  edr-agent-linux-amd64",
	})
	if p, err := Place(src, dst, "1.4.23"); err != nil || p.Mode != PlaceHeld {
		t.Fatalf("前提: 1 回目は held のはず: %+v %v", p, err)
	}

	staged := filepath.Join(dst, StagedDirName, "1.4.23")
	signDir(t, staged, "1.4.23")
	if st := CheckManifest(dst, "1.4.22"); st.Staged == nil || st.Staged.State != StagedAwaitingRestart {
		t.Fatalf("署名済みの置き場が「再起動待ち」に見えません: %+v", st.Staged)
	}

	p, err := Place(src, dst, "1.4.23")
	if err != nil {
		t.Fatalf("Place: %v", err)
	}
	if p.Mode != PlacePromoted {
		t.Fatalf("Mode = %q, want %q", p.Mode, PlacePromoted)
	}
	if p.HeldVersion != "" {
		t.Errorf("入れ替えたのに版を据え置いています: %q", p.HeldVersion)
	}
	st := CheckManifest(dst, "1.4.23")
	if !st.Deliverable() {
		t.Fatalf("入れ替えたあと配れません: %s", st.Reason())
	}
	if got := read(t, filepath.Join(dst, "edr-agent-linux-amd64.sha256")); got != "sum  edr-agent-linux-amd64" {
		t.Errorf("一覧に載らないファイル（.sha256）が入れ替わっていません: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dst, StagedDirName)); !os.IsNotExist(err) {
		t.Error("入れ替えたあとも署名待ちの置き場が残っています")
	}
	if st.Staged != nil {
		t.Errorf("入れ替えたのに署名待ちが見えています: %+v", st.Staged)
	}

	// 3 回目の起動は何もしない。
	if p, err := Place(src, dst, "1.4.23"); err != nil || p.Mode != PlaceInSync {
		t.Errorf("入れ替え後の起動 = %+v %v, want in_sync", p, err)
	}
}

// **別のイメージのために署名された一式は入れ替えないこと。**
//
// 署名待ちのあいだにもう一度作り直されると、署名した中身と動いているイメージが
// ずれる。入れ替えると「提示した版（このイメージ）」と「配る中身（前のイメージ）」が
// ずれるので、置き場を作り直し、古い一覧と署名は捨てる（残すと署名済みに見える）。
func TestStagedSetSignedForAnotherBuildIsNotPromoted(t *testing.T) {
	dst := servedSigned(t, "1.4.22", map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.22"})
	first := image(t, map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.23-a"})
	if _, err := Place(first, dst, "1.4.23"); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(dst, StagedDirName, "1.4.23")
	signDir(t, staged, "1.4.23")

	second := image(t, map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.23-b"})
	p, err := Place(second, dst, "1.4.23")
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != PlaceHeld {
		t.Fatalf("Mode = %q, want held（別の中身への署名で入れ替えてはいけない）", p.Mode)
	}
	if got := read(t, filepath.Join(dst, "edr-agent-linux-amd64")); got != "AGENT-1.4.22" {
		t.Errorf("配布中のバイナリが書き換えられました: %q", got)
	}
	if got := read(t, filepath.Join(staged, "edr-agent-linux-amd64")); got != "AGENT-1.4.23-b" {
		t.Errorf("置き場がいま動いているイメージの中身になっていません: %q", got)
	}
	for _, n := range []string{updater.ReleaseManifestName, updater.ReleaseManifestSigName} {
		if _, err := os.Stat(filepath.Join(staged, n)); !os.IsNotExist(err) {
			t.Errorf("前の中身に対する %s が置き場に残っています（署名済みに見えてしまう）", n)
		}
	}
	if st := CheckManifest(dst, "1.4.22"); st.Staged == nil || st.Staged.State != StagedAwaitingSignature {
		t.Errorf("署名待ちに戻っていません: %+v", st.Staged)
	}
}

// **前のイメージの置き場は残さないこと。** 署名待ちは常にいま動いているイメージの 1 組。
func TestOnlyTheCurrentBuildIsStaged(t *testing.T) {
	dst := servedSigned(t, "1.4.22", map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.22"})
	if _, err := Place(image(t, map[string]string{"edr-agent-linux-amd64": "A23"}), dst, "1.4.23"); err != nil {
		t.Fatal(err)
	}
	if _, err := Place(image(t, map[string]string{"edr-agent-linux-amd64": "A24"}), dst, "1.4.24"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, StagedDirName, "1.4.23")); !os.IsNotExist(err) {
		t.Error("前のイメージの置き場 1.4.23 が残っています。どれに署名すればよいか分からなくなります")
	}
}

// マニフェストが無ければ、従来どおりイメージが正（配布ディレクトリへ展開する）。
func TestWithoutAManifestTheImageIsStillAuthoritative(t *testing.T) {
	dst := t.TempDir()
	write(t, filepath.Join(dst, "edr-agent-linux-amd64"), "OLD")
	src := image(t, map[string]string{"edr-agent-linux-amd64": "NEW"})

	p, err := Place(src, dst, "1.4.23")
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != PlaceSeeded || p.HeldVersion != "" {
		t.Fatalf("Placement = %+v, want seeded", p)
	}
	if got := read(t, filepath.Join(dst, "edr-agent-linux-amd64")); got != "NEW" {
		t.Errorf("イメージの配布物が出ていません: %q", got)
	}
}

// **既に配れていない一式は守らないこと。** 据え置いても誰も更新できず、
// 提示する版まで古いまま固定してしまう。署名する人は配布ディレクトリそのものに
// 署名する従来の手順を踏めばよい。
func TestABrokenServedSetIsNotProtected(t *testing.T) {
	for name, breakIt := range map[string]func(dst string){
		"署名が合わない": func(dst string) {
			write(t, filepath.Join(dst, updater.ReleaseManifestSigName), signFor(t, "something else"))
		},
		"配布物が食い違っている": func(dst string) {
			write(t, filepath.Join(dst, "edr-agent-linux-amd64"), "HAND-PLACED")
		},
	} {
		t.Run(name, func(t *testing.T) {
			dst := servedSigned(t, "1.4.22", map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.22"})
			breakIt(dst)
			p, err := Place(image(t, map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.23"}), dst, "1.4.23")
			if err != nil {
				t.Fatal(err)
			}
			if p.Mode != PlaceSeeded {
				t.Errorf("Mode = %q, want seeded", p.Mode)
			}
			if got := read(t, filepath.Join(dst, "edr-agent-linux-amd64")); got != "AGENT-1.4.23" {
				t.Errorf("イメージの配布物が出ていません: %q", got)
			}
		})
	}
}

// イメージに戻した（配布中と同じ中身になった）なら、残っている置き場は古い。
func TestInSyncClearsStaleStaging(t *testing.T) {
	files := map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.22"}
	dst := servedSigned(t, "1.4.22", files)
	if _, err := Place(image(t, map[string]string{"edr-agent-linux-amd64": "A23"}), dst, "1.4.23"); err != nil {
		t.Fatal(err)
	}
	p, err := Place(image(t, files), dst, "1.4.22")
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != PlaceInSync {
		t.Errorf("Mode = %q, want in_sync", p.Mode)
	}
	if _, err := os.Stat(filepath.Join(dst, StagedDirName)); !os.IsNotExist(err) {
		t.Error("古い署名待ちの置き場が残っています")
	}
}

// 版が区切り文字を含んでも、置き場の外へ書かないこと。
func TestStagedSlotStaysInsideTheStagingArea(t *testing.T) {
	for _, v := range []string{"", ".", "..", "../x", `a\b`} {
		if got := stagedSlot(v); got != "unversioned" {
			t.Errorf("stagedSlot(%q) = %q", v, got)
		}
	}
	if got := stagedSlot("1.4.23"); got != "1.4.23" {
		t.Errorf("stagedSlot(1.4.23) = %q", got)
	}
}

// **署名待ちは指標に出ること。** deliverable は 1 のままなので、ここに出さないと
// 作り直した中身がいつまでも端末に届かない状態が、どの警報からも見えない。
func TestObserveReportsStagedState(t *testing.T) {
	dst := servedSigned(t, "1.4.22", map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.22"})
	if _, err := Place(image(t, map[string]string{"edr-agent-linux-amd64": "A23"}), dst, "1.4.23"); err != nil {
		t.Fatal(err)
	}
	st := Observe(dst, "1.4.22")
	if !st.Deliverable() {
		t.Fatalf("前提: 配れているはず: %s", st.Reason())
	}
	if v := gaugeValue(t, metrics.AgentDistStaged.WithLabelValues(StagedAwaitingSignature)); v != 1 {
		t.Errorf("edr_agent_dist_staged{state=awaiting_signature} = %v, want 1", v)
	}
	if v := gaugeValue(t, metrics.AgentDistStaged.WithLabelValues(StagedAwaitingRestart)); v != 0 {
		t.Errorf("edr_agent_dist_staged{state=awaiting_restart} = %v, want 0", v)
	}

	_ = os.RemoveAll(filepath.Join(dst, StagedDirName))
	Observe(dst, "1.4.22")
	if v := gaugeValue(t, metrics.AgentDistStaged.WithLabelValues(StagedAwaitingSignature)); v != 0 {
		t.Errorf("置き場が無くなったのに awaiting_signature = %v のまま（鳴り続ける）", v)
	}
}

// **イメージが作らない配布物（防御版など）を、署名待ちの一式から落とさないこと。**
//
// 署名する人は置き場を一覧にするので、置き場に無いものは新しい一覧に載らない。
// 入れ替えたあと、その variant の端末は「署名済みマニフェストに variant=prevention
// 向けの agent がありません」で更新を見送る。
func TestArtifactsTheImageDoesNotBuildSurviveTheSwap(t *testing.T) {
	dst := servedSigned(t, "1.4.22", map[string]string{
		"edr-agent-linux-amd64":                  "AGENT-1.4.22",
		"edr-agent-windows-amd64-prevention.exe": "PREVENTION",
	})
	src := image(t, map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.23"})
	if p, err := Place(src, dst, "1.4.23"); err != nil || p.Mode != PlaceHeld {
		t.Fatalf("前提: held のはず: %+v %v", p, err)
	}
	staged := filepath.Join(dst, StagedDirName, "1.4.23")
	if got := read(t, filepath.Join(staged, "edr-agent-windows-amd64-prevention.exe")); got != "PREVENTION" {
		t.Fatalf("防御版が署名待ちの一式にありません: %q", got)
	}

	signDir(t, staged, "1.4.23")
	if p, err := Place(src, dst, "1.4.23"); err != nil || p.Mode != PlacePromoted {
		t.Fatalf("入れ替わりません: %+v %v", p, err)
	}
	// 一覧は構造で読む。文字列として探すと、notes などの別の欄に名前が出た
	// だけでも「載っている」になり、端末が実際に読む artifacts を見ていない。
	var m updater.ReleaseManifest
	if err := json.Unmarshal([]byte(read(t, filepath.Join(dst, updater.ReleaseManifestName))), &m); err != nil {
		t.Fatalf("入れ替えた一覧を読めません: %v", err)
	}
	listed := false
	for _, a := range m.Artifacts {
		if a.Filename == "edr-agent-windows-amd64-prevention.exe" {
			listed = true
		}
	}
	if !listed {
		t.Error("入れ替えた一覧に防御版が載っていません。その variant の端末は更新を受け取れません")
	}
}
