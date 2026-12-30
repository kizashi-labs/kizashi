package scheduler

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
)

// fakeQuerier は更新の結果（動いた行数・閉じたアラート数）を呼び出しごとに決め打ちで返す。
type fakeQuerier struct {
	counts [][2]int
	errs   []error
	calls  int
}

type fakeCountRow struct {
	counts [2]int
	err    error
}

func (r fakeCountRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	for i := range r.counts {
		*(dest[i].(*int)) = r.counts[i]
	}
	return nil
}

func (f *fakeQuerier) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	i := f.calls
	f.calls++
	var r fakeCountRow
	if i < len(f.errs) {
		r.err = f.errs[i]
	}
	if i < len(f.counts) {
		r.counts = f.counts[i]
	}
	return r
}

// 在庫に同じ名前の行が複数あると、同じ行が何度も候補に挙がる。
// 2 回目以降は status='open' に当たらず 0 行になる。
// ここを数えると、DB の実態より多い件数を報告してしまう（実測 151 対 33）。
func TestWritePatchedCountsOnlyRowsActuallyUpdated(t *testing.T) {
	fixes := []distroFix{
		{"id-1", "CVE-2022-0392", "vim", "vim", "2:8.2.3995-1ubuntu2.36", "2:8.0.1453-1ubuntu1.10"},
		{"id-1", "CVE-2022-0392", "vim", "vim", "2:8.2.3995-1ubuntu2.36", "2:8.1.2269-1ubuntu5.11"},
		{"id-1", "CVE-2022-0392", "vim", "vim", "2:8.2.3995-1ubuntu2.36", "8.2.4218"},
		{"id-2", "CVE-2022-0407", "vim", "vim", "2:8.2.3995-1ubuntu2.36", "8.2.4219"},
	}
	// id-1 は 1 回目だけ動き、2・3 回目は 0 行。id-2 は動く。
	ex := &fakeQuerier{counts: [][2]int{{1, 2}, {0, 0}, {0, 0}, {1, 1}}}

	got, closed := writePatched(context.Background(), ex, fixes)

	if ex.calls != len(fixes) {
		t.Fatalf("UPDATE の回数 = %d, want %d（候補は全部試すこと）", ex.calls, len(fixes))
	}
	if got != 2 {
		t.Errorf("patched = %d, want 2（実際に動いた行だけ数える）", got)
	}
	if closed != 3 {
		t.Errorf("閉じたアラート = %d, want 3", closed)
	}
}

// エラーになった行は数えない。後続も止めない。
func TestWritePatchedSkipsFailedRows(t *testing.T) {
	fixes := []distroFix{
		{"id-1", "CVE-1", "vim", "vim", "2", "1"},
		{"id-2", "CVE-2", "cron", "cron", "2", "1"},
	}
	ex := &fakeQuerier{
		counts: [][2]int{{0, 0}, {1, 1}},
		errs:   []error{errors.New("接続が切れた"), nil},
	}

	got, closed := writePatched(context.Background(), ex, fixes)

	if ex.calls != 2 {
		t.Fatalf("UPDATE の回数 = %d, want 2（1 行目の失敗で打ち切らないこと）", ex.calls)
	}
	if got != 1 || closed != 1 {
		t.Errorf("patched = %d・閉じたアラート = %d, want 1・1", got, closed)
	}
}

// 候補が無いときは UPDATE を 1 回も撃たない。
func TestWritePatchedNoFixes(t *testing.T) {
	ex := &fakeQuerier{}
	if got, closed := writePatched(context.Background(), ex, nil); got != 0 || closed != 0 {
		t.Errorf("patched = %d・閉じたアラート = %d, want 0・0", got, closed)
	}
	if ex.calls != 0 {
		t.Errorf("UPDATE の回数 = %d, want 0", ex.calls)
	}
}
