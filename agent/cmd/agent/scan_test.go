package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func writeFile(t *testing.T, path string, size int) {
	t.Helper()
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// ── scanCanceller ────────────────────────────────────────────────

func TestScanCanceller_StopWithNoScan(t *testing.T) {
	var c scanCanceller
	if c.stop() {
		t.Error("stop() with no running scan should return false")
	}
}

func TestScanCanceller_BeginThenStop(t *testing.T) {
	var c scanCanceller
	ctx, release := c.begin()
	defer release()

	if !c.stop() {
		t.Fatal("stop() should report a running scan")
	}
	select {
	case <-ctx.Done():
		// cancelled as expected
	default:
		t.Error("scan context should be cancelled after stop()")
	}
}

func TestScanCanceller_BeginSupersedesPrior(t *testing.T) {
	var c scanCanceller
	ctx1, release1 := c.begin()
	defer release1()
	ctx2, release2 := c.begin() // a new scan supersedes scan 1
	defer release2()

	select {
	case <-ctx1.Done():
		// prior scan cancelled by the new begin()
	default:
		t.Error("starting a new scan should cancel the prior one")
	}
	select {
	case <-ctx2.Done():
		t.Error("the newly started scan should not be cancelled")
	default:
	}
}

// ── scanFilesWithCancel ──────────────────────────────────────────

func TestScanFilesWithCancel_FullScanCountsRegularFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), 10)
	writeFile(t, filepath.Join(dir, "b.txt"), 10)
	writeFile(t, filepath.Join(dir, "c.bin"), 10)
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "sub", "d.txt"), 10)

	scanned, matched, matches, cancelled := scanFilesWithCancel(
		context.Background(), []string{dir}, 64*1024,
		func(path string, _ os.FileInfo) ([]scanMatch, bool) {
			if filepath.Base(path) == "c.bin" {
				return []scanMatch{{File: path, Rule: "TestRule"}}, true
			}
			return nil, true
		})

	if cancelled {
		t.Error("a completed scan should not be marked cancelled")
	}
	if scanned != 4 {
		t.Errorf("scanned = %d, want 4 (regular files only; directories excluded)", scanned)
	}
	if matched != 1 || len(matches) != 1 {
		t.Errorf("matched = %d / matches = %d, want 1 / 1", matched, len(matches))
	}
}

func TestScanFilesWithCancel_SkipsOversizeAndUncounted(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "small.txt"), 10)
	writeFile(t, filepath.Join(dir, "big.txt"), 200) // excluded by maxSize
	writeFile(t, filepath.Join(dir, "err.txt"), 10)  // scanFile reports not-counted

	scanned, matched, _, cancelled := scanFilesWithCancel(
		context.Background(), []string{dir}, 100,
		func(path string, _ os.FileInfo) ([]scanMatch, bool) {
			if filepath.Base(path) == "err.txt" {
				return nil, false // e.g. ScanFile error → not counted
			}
			return nil, true
		})

	if cancelled {
		t.Error("should not be cancelled")
	}
	if scanned != 1 {
		t.Errorf("scanned = %d, want 1 (big.txt over size, err.txt not counted)", scanned)
	}
	if matched != 0 {
		t.Errorf("matched = %d, want 0", matched)
	}
}

func TestScanFilesWithCancel_AbortsOnCancel(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		writeFile(t, filepath.Join(dir, fmt.Sprintf("f%02d.txt", i)), 10)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	count := 0
	scanned, _, _, cancelled := scanFilesWithCancel(
		ctx, []string{dir}, 64*1024,
		func(_ string, _ os.FileInfo) ([]scanMatch, bool) {
			mu.Lock()
			count++
			if count == 3 {
				cancel() // request stop mid-walk
			}
			mu.Unlock()
			return nil, true
		})

	if !cancelled {
		t.Error("scan interrupted mid-walk should be marked cancelled")
	}
	if scanned >= 20 {
		t.Errorf("scanned = %d, want < 20 (walk should abort early)", scanned)
	}
}

// 自分のルール一式の置き場は手動スキャンから外す（insideDir）。
func TestInsideDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rules")
	for _, c := range []struct {
		path string
		want bool
	}{
		{filepath.Join(dir, "rules.json"), true},
		{filepath.Join(dir, "rules.json.sig"), true},
		{dir, true},
		{filepath.Join(dir, "sub", "x"), true},
		{dir + "2", false}, // 名前が同じ前置きで始まる隣のディレクトリ
		{filepath.Join(filepath.Dir(dir), "config.toml"), false},
		{filepath.Join(dir, "..", "other", "rules.json"), false},
	} {
		if got := insideDir(c.path, dir); got != c.want {
			t.Errorf("insideDir(%q) = %v, want %v", c.path, got, c.want)
		}
	}
	if insideDir(filepath.Join(dir, "rules.json"), "") {
		t.Error("dir が空なら何も外さない")
	}
}

// ── 時間の上限（manualScanBudget） ─────────────────────────────────

// 上限に達したら止まり、理由は「時間切れ」になる。それまでに走査した分は
// 数えたまま返る（送る結果が空にならない）。2026-12-11 の ENDPOINT-01 では、
// 上限が無かったので 2 時間 38 分走って結果を 1 件も残さずに途切れた。
func TestScanBudgetStopsAndKeepsWhatWasScanned(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		writeFile(t, filepath.Join(dir, fmt.Sprintf("f%02d.txt", i)), 10)
	}

	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()
	budget, cancelBudget := context.WithTimeout(parent, time.Hour)
	defer cancelBudget()

	// 5 本目を走査したところで時計を進めた代わりに、期限を過ぎた文脈へ
	// 差し替える（WithDeadline を過去にすると即座に DeadlineExceeded になる）。
	expired, cancelExpired := context.WithDeadline(parent, time.Now().Add(-time.Second))
	defer cancelExpired()
	count := 0
	scanned, matched, matches, cancelled := scanFilesWithCancel(
		ctxSwitcher{first: budget, then: expired, after: 5, n: &count}, []string{dir}, 1024,
		func(path string, _ os.FileInfo) ([]scanMatch, bool) {
			count++
			return []scanMatch{{File: path, Rule: "R"}}, true
		})

	if !cancelled {
		t.Fatal("上限に達した走査は途中で止まるはず")
	}
	if scanned != 5 || matched != 5 || len(matches) != 5 {
		t.Errorf("scanned/matched/matches = %d/%d/%d, want 5/5/5（止まるまでの分は残す）", scanned, matched, len(matches))
	}
	if got := scanStopReason(parent, expired); got != "timed_out" {
		t.Errorf("stop reason = %q, want timed_out", got)
	}
}

func TestScanStopReason(t *testing.T) {
	live := context.Background()

	cancelledParent, c1 := context.WithCancel(context.Background())
	c1()
	expired, c2 := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer c2()
	// 人が止め、しかも期限も過ぎている
	both, c3 := context.WithDeadline(cancelledParent, time.Now().Add(-time.Second))
	defer c3()
	plainCancelled, c4 := context.WithCancel(context.Background())
	c4()

	cases := []struct {
		name           string
		parent, budget context.Context
		want           string
	}{
		{"止まっていない", live, live, ""},
		{"時間切れ", live, expired, "timed_out"},
		{"利用者の停止", cancelledParent, cancelledParent, "cancelled"},
		{"両方なら止めたのは人", cancelledParent, both, "cancelled"},
		{"期限ではない取り消し", live, plainCancelled, "cancelled"},
	}
	for _, tc := range cases {
		if got := scanStopReason(tc.parent, tc.budget); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// ctxSwitcher は after 本を走査するまでは first、その後は then として振る舞う。
// 走査の途中で期限が来たことを、待たずに作るための試験用の文脈。
type ctxSwitcher struct {
	first, then context.Context
	after       int
	n           *int
}

func (c ctxSwitcher) cur() context.Context {
	if *c.n >= c.after {
		return c.then
	}
	return c.first
}
func (c ctxSwitcher) Deadline() (time.Time, bool) { return c.cur().Deadline() }
func (c ctxSwitcher) Done() <-chan struct{}       { return c.cur().Done() }
func (c ctxSwitcher) Err() error                  { return c.cur().Err() }
func (c ctxSwitcher) Value(k any) any             { return c.cur().Value(k) }
