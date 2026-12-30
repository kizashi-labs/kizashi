package envcheck

// 重い試験を前半・後半に分けて流す道具（scripts/go-test-split.sh）が、
// **走らなかった試験を緑に見せない**こと。
//
// 中で何を測っているかは scripts/tests/go-test-split.sh にある。使い捨ての Go
// モジュールを建てて走らせるので、DB もこのリポジトリの試験も要らない。

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSplitGoTestsRunEveryTest(t *testing.T) {
	root := repoRootForDSNScan(t)
	for _, tool := range []string{"bash", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s がありません（%v）。この検査は走っていません", tool, err)
		}
	}
	out, err := exec.Command("bash", filepath.Join(root, "scripts", "tests", "go-test-split.sh")).CombinedOutput()
	if err != nil {
		t.Fatalf("試験を分けて流す道具の検査が落ちました（%v）:\n%s", err, out)
	}
	if !strings.Contains(string(out), "13 件すべて意図どおりです") {
		t.Errorf("検査が 13 件を走り切っていません。0 件は緑ではありません:\n%s", out)
	}
}
