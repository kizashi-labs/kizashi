package envcheck

// **CI の migration は本番の起動と同じ経路で流し、失敗を捨てない**（2026-12-18 見直し B7）。
//
// 本番は cmd/api の RUN_MIGRATIONS=true → store.RunMigrations で、1 ファイルを
// 1 トランザクションで流し、1 本でも落ちれば api が起動しない。CI は
// `psql -f … 2>/dev/null || true` で流していたので、本番の起動で落ちる migration
// が緑で通っていた（例: CREATE INDEX CONCURRENTLY は psql では通り、本番では
// 「cannot run inside a transaction block」で落ちる。2026-12-21 に実測）。
//
// いまは 4 つのワークフロー（ci・ci-selfhosted・夜間の integration・fp-soak）が
// cmd/migrate（store.RunMigrations を呼ぶだけ）で流す。
// ここでは、DB を用意する段がその形のままであることを見る。注記を落としてから
// YAML として読むので、注記に同じ文字列があっても満たされない。

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
	"gopkg.in/yaml.v3"
)

func TestCIMigrationsUseTheProductionRunner(t *testing.T) {
	root := repoRoot(t)
	cases := []struct {
		file, step string
	}{
		{".github/workflows/ci.yml", "Run migrations"},
		{".github/workflows/ci-selfhosted.yml", "ジョブ専用の DB を作り、migration を流す"},
		{".github/workflows/integration.yml", "Run migrations & start API"},
	}
	for _, c := range cases {
		code, err := srcscan.ReadCodeOf(filepath.Join(root, filepath.FromSlash(c.file)))
		if err != nil {
			t.Fatalf("%s を読めません: %v", c.file, err)
		}
		var wf struct {
			Jobs map[string]struct {
				Steps []struct {
					Name string `yaml:"name"`
					Run  string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal([]byte(code), &wf); err != nil {
			t.Fatalf("%s を YAML として読めません: %v", c.file, err)
		}
		found := 0
		for job, j := range wf.Jobs {
			for _, s := range j.Steps {
				if s.Name != c.step {
					continue
				}
				found++
				if !strings.Contains(s.Run, "go run ./cmd/migrate") {
					t.Errorf("%s の %s/%q が cmd/migrate（本番と同じ store.RunMigrations）で流していません", c.file, job, c.step)
				}
				for _, l := range strings.Split(s.Run, "\n") {
					if strings.Contains(l, "psql") && strings.Contains(l, "migrations/") {
						t.Errorf("%s の %s/%q が psql で migration を流しています（失敗を捨て、文ごとに確定する。本番と違う）: %s",
							c.file, job, c.step, strings.TrimSpace(l))
					}
					if strings.Contains(l, "cmd/migrate") && strings.Contains(l, "|| true") {
						t.Errorf("%s の %s/%q が migration の失敗を捨てています: %s", c.file, job, c.step, strings.TrimSpace(l))
					}
				}
			}
		}
		if found == 0 {
			t.Errorf("%s に %q の段がありません（名前を変えたならこの検査も合わせること）", c.file, c.step)
		}
	}
}
