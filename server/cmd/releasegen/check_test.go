package main

import (
	"bytes"
	"strings"
	"testing"
)

// 一覧の無い（＝署名もされていない）ディレクトリは配れない。終了コードで止まること。
// scripts/release.sh publish は、ここが 0 でなければ配布ディレクトリに何も入れない。
func TestRunCheckRefusesADirectoryWithoutAManifest(t *testing.T) {
	var out bytes.Buffer
	if code := runCheck(&out, t.TempDir(), "1.4.38"); code != 1 {
		t.Fatalf("一覧の無いディレクトリで終了コード %d（want 1）。出力:\n%s", code, out.String())
	}
	if !strings.Contains(out.String(), "deliverable=false") {
		t.Errorf("deliverable=false が出ていない:\n%s", out.String())
	}
}
