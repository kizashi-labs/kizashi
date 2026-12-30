package detection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/redact"
)

// 取り込みは、コマンドの中の秘密を伏せてから検知へ渡す（redact.JSON）。
// ルールが探している文字列そのものを伏せると、そのルールは黙って鳴らなくなる。
func TestRedactionLeavesRuleStringsAlone(t *testing.T) {
	contents := append([]string{}, builtinSigmaRules...)
	packs, _ := filepath.Glob(filepath.Join(repoRootForCategoryTest(t), "rulepacks", "*.json"))
	for _, p := range packs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var pk struct {
			Rules []struct {
				Content string `json:"content"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(b, &pk); err != nil {
			t.Fatal(err)
		}
		for _, r := range pk.Rules {
			contents = append(contents, r.Content)
		}
	}
	lines := 0
	for _, c := range contents {
		for _, l := range strings.Split(c, "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "#") || strings.HasPrefix(l, "description:") {
				continue
			}
			lines++
			if got := redact.Command(l); got != l {
				t.Errorf("ルールの文字列が伏せられます: %s → %s", l, got)
			}
		}
	}
	if len(packs) < 1 || lines < 2500 {
		t.Fatalf("読めたのは %d 束・%d 行。走査できていません", len(packs), lines)
	}
}
