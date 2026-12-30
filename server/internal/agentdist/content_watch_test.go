package agentdist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/updater"
)

// writeDist は配布ディレクトリを作り、release.json も実体に合わせて書きます。
//
// **並び順は map の反復順まかせ**です。順序を固定して見たいときは
// writeDistOrdered を使ってください。
func writeDist(t *testing.T, version string, files map[string]string) string {
	t.Helper()
	order := make([]string, 0, len(files))
	for name := range files {
		order = append(order, name)
	}
	return writeDistOrdered(t, version, order, files)
}

// writeDistOrdered は release.json の artifacts の**並び順を呼び出し側が決め**ます。
//
// map の反復順まかせにすると、並び順に依存する不具合が運で素通りします。
func writeDistOrdered(t *testing.T, version string, order []string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var arts []updater.ReleaseArtifact
	for _, name := range order {
		body := files[name]
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatalf("%s を書けません: %v", name, err)
		}
		sum := sha256.Sum256([]byte(body))
		arts = append(arts, updater.ReleaseArtifact{
			Filename: name, Binary: "agent", Platform: "linux", Arch: "amd64",
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	m := updater.ReleaseManifest{
		SchemaVersion: updater.ReleaseManifestSchemaVersion,
		Version:       version,
		CreatedAt:     time.Now().UTC(),
		Artifacts:     arts,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("マニフェストを作れません: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, updater.ReleaseManifestName), raw, 0o644); err != nil {
		t.Fatalf("release.json を書けません: %v", err)
	}
	return dir
}

// TestContentHashesSeeDiskNotManifest は、**マニフェストの値ではなく実体**を
// 控えていること。
//
// ★ここが核心です。攻撃でも事故でも、**マニフェストは実体に合わせて
// 作り直せます**。マニフェストの `sha256` を写しただけの値は、作り直しに
// 追随してしまい、何も検出しません。
func TestContentHashesSeeDiskNotManifest(t *testing.T) {
	dir := writeDist(t, "1.0.0", map[string]string{"edr-agent-linux-amd64": "ほんとうの中身"})
	before := CheckManifest(dir, "1.0.0")

	// マニフェストはそのまま、**実体だけ**を差し替える（＝不一致になる状態）。
	if err := os.WriteFile(filepath.Join(dir, "edr-agent-linux-amd64"), []byte("すりかえ"), 0o644); err != nil {
		t.Fatalf("書けません: %v", err)
	}
	after := CheckManifest(dir, "1.0.0")

	if len(after.Mismatched) == 0 {
		t.Fatal("前提が崩れています: 実体だけ差し替えたのに不一致が出ていません")
	}
	sum := sha256.Sum256([]byte("すりかえ"))
	if got, want := after.ContentHashes["edr-agent-linux-amd64"], hex.EncodeToString(sum[:]); got != want {
		t.Errorf("実体のハッシュが控えられていません: got %q want %q（マニフェストの値を写していませんか）", got, want)
	}
	if before.ContentHashes["edr-agent-linux-amd64"] == after.ContentHashes["edr-agent-linux-amd64"] {
		t.Error("実体を差し替えたのにハッシュが同じです")
	}
}

// TestContentHashesNilWhenManifestUnreadable は、読めないときに値を作らないこと。
//
// **「読めなかった」を「中身が変わった」と言わない。**
func TestContentHashesNilWhenManifestUnreadable(t *testing.T) {
	st := CheckManifest(t.TempDir(), "1.0.0") // release.json が無い
	if st.ManifestPresent {
		t.Fatal("前提が崩れています")
	}
	if st.ContentHashes != nil {
		t.Errorf("マニフェストが無いのにハッシュが付いています: %v", st.ContentHashes)
	}
}

// swapCount は警報の元になる counter の現在値です。
func swapCount(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.AgentManifestContentChanged.Write(&m); err != nil {
		t.Fatalf("counter を読めません: %v", err)
	}
	return m.GetCounter().GetValue()
}

func state(version string, hashes map[string]string) ManifestState {
	return ManifestState{ManifestVersion: version, ContentHashes: hashes}
}

func names(sw []swappedFile) []string {
	out := make([]string, 0, len(sw))
	for _, s := range sw {
		out = append(out, s.Name)
	}
	return out
}

// TestContentWatch は比較の規則を 1 つずつ確かめます。
//
// 各行は「この形で鳴る／鳴らない」を 1 つだけ持ちます。
func TestContentWatch(t *testing.T) {
	cases := []struct {
		name  string
		steps []ManifestState
		want  []string // 最後の周で入れ替わったと言うべきファイル
	}{
		{
			// ★2026-09-24 の形。版据え置きで 1 件だけ入れ替わる。
			name: "版据え置きで中身が変わると鳴る",
			steps: []ManifestState{
				state("1.4.14", map[string]string{"win.exe": "aaa", "linux": "bbb"}),
				state("1.4.14", map[string]string{"win.exe": "zzz", "linux": "bbb"}),
			},
			want: []string{"win.exe"},
		},
		{
			name: "同じ中身なら鳴らない",
			steps: []ManifestState{
				state("1.4.14", map[string]string{"win.exe": "aaa"}),
				state("1.4.14", map[string]string{"win.exe": "aaa"}),
			},
		},
		{
			name: "版が変わるのは普通の配備なので鳴らない",
			steps: []ManifestState{
				state("1.4.14", map[string]string{"win.exe": "aaa"}),
				state("1.4.15", map[string]string{"win.exe": "zzz"}),
			},
		},
		{
			// レビュー指摘: 一覧にファイルを足しただけで critical が鳴っていた。
			name: "同じ版のまま一覧にファイルを足しただけなら鳴らない",
			steps: []ManifestState{
				state("1.4.14", map[string]string{"linux": "bbb"}),
				state("1.4.14", map[string]string{"linux": "bbb", "linux-ebpf": "ccc"}),
			},
		},
		{
			name: "一覧からファイルが外れただけなら鳴らない",
			steps: []ManifestState{
				state("1.4.14", map[string]string{"linux": "bbb", "linux-ebpf": "ccc"}),
				state("1.4.14", map[string]string{"linux": "bbb"}),
			},
		},
		{
			// レビュー指摘: 読めない周を挟むと前回値が空で上書きされ、比較が飛んでいた。
			name: "読めない周を挟んでも A と B を比べて鳴る",
			steps: []ManifestState{
				state("1.4.14", map[string]string{"win.exe": "aaa"}),
				state("", nil),
				state("1.4.14", map[string]string{"win.exe": "zzz"}),
			},
			want: []string{"win.exe"},
		},
		{
			name: "1 周だけ一覧から外して別物で戻しても鳴る",
			steps: []ManifestState{
				state("1.4.14", map[string]string{"win.exe": "aaa", "linux": "bbb"}),
				state("1.4.14", map[string]string{"linux": "bbb"}),
				state("1.4.14", map[string]string{"win.exe": "zzz", "linux": "bbb"}),
			},
			want: []string{"win.exe"},
		},
		{
			name: "複数件は名前順で返す",
			steps: []ManifestState{
				state("1.4.14", map[string]string{"c": "1", "a": "1", "b": "1"}),
				state("1.4.14", map[string]string{"c": "2", "a": "2", "b": "1"}),
			},
			want: []string{"a", "c"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var w contentWatch
			var got []swappedFile
			for i, st := range tc.steps {
				got = w.observe(st)
				if i < len(tc.steps)-1 && len(got) != 0 {
					t.Fatalf("%d 周目で鳴りました（最後の周だけを見たい）: %v", i, names(got))
				}
			}
			if g := names(got); strings.Join(g, ",") != strings.Join(tc.want, ",") {
				t.Errorf("入れ替わり: got %v want %v", g, tc.want)
			}
		})
	}
}

// TestContentWatchReportsBeforeAndAfter は、ログに出す前後の値が正しいこと。
func TestContentWatchReportsBeforeAndAfter(t *testing.T) {
	var w contentWatch
	w.observe(state("1.4.14", map[string]string{"win.exe": "aaa"}))
	got := w.observe(state("1.4.14", map[string]string{"win.exe": "zzz"}))
	if len(got) != 1 || got[0].Before != "aaa" || got[0].After != "zzz" {
		t.Errorf("got %+v", got)
	}
}

// TestReportSwappedCountsOncePerObservation は、警報の元になる counter を
// **実際に**進めること。
//
// レビュー指摘: `Inc()` を消しても、以前はどの検査も落ちませんでした。
func TestReportSwappedCountsOncePerObservation(t *testing.T) {
	before := swapCount(t)

	reportSwapped("/dist", "1.4.14", nil)
	if d := swapCount(t) - before; d != 0 {
		t.Fatalf("入れ替わりが無いのに数えました: +%v", d)
	}

	reportSwapped("/dist", "1.4.14", []swappedFile{
		{Name: "a", Before: "1", After: "2"},
		{Name: "b", Before: "1", After: "2"},
	})
	if d := swapCount(t) - before; d != 1 {
		t.Errorf("1 周の入れ替わりで +1 のはずが +%v（警報 EDRAgentArtifactsSwappedInPlace はこの counter だけを見ます）", d)
	}
}

// TestWatchCountsInPlaceSwap は、Watch が比較と counter を**実際に繋いでいる**こと。
//
// 2026-09-24 の形（実体を差し替え、release.json も作り直し、版は据え置き）を
// 動いている Watch の下で起こし、counter が進むのを待ちます。
func TestWatchCountsInPlaceSwap(t *testing.T) {
	dir := writeDist(t, "1.4.14", map[string]string{"edr-agent-linux-amd64": "もとのバイナリ"})
	before := swapCount(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { Watch(ctx, dir, "1.4.14", 20*time.Millisecond, nil); close(done) }()
	defer func() { cancel(); <-done }()

	// 初回の観測（Watch の冒頭で同期に走る）が終わってから差し替えたい。
	// 差し替え前に数えていないことも併せて確かめる。
	time.Sleep(200 * time.Millisecond)
	if d := swapCount(t) - before; d != 0 {
		t.Fatalf("何も変えていないのに数えました: +%v", d)
	}

	swapped := writeDist(t, "1.4.14", map[string]string{"edr-agent-linux-amd64": "置き換えられたバイナリ"})
	for _, name := range []string{"edr-agent-linux-amd64", updater.ReleaseManifestName} {
		raw, err := os.ReadFile(filepath.Join(swapped, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if swapCount(t)-before >= 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("版据え置きで実体を差し替えたのに、Watch が counter を進めませんでした")
}
