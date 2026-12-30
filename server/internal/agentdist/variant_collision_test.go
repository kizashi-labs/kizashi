package agentdist

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 同じ名前に書き込む経路が 2 つあるなら、**どちらが勝つかを決めてあること。**
//
// 実測 (2026-10-27): イメージが作る 13 名とワークフローが downloads/ へ置く
// 6 名の積集合は `edr-agent-linux-amd64-ebpf` の 1 つだけでした。それが
// Seed の「イメージを正とする」に落ちていたため、別経路が配った LSM 強制版が
// api の起動のたびに通常版の複製で消えていました。
//
// 名前が増えたときに同じ形を踏まないよう、積集合を数えて、下の表に無い名前が
// あれば落とします。**ここで落ちたら、表に足す前に「どちらが勝つべきか」を
// 決めてください。**
var collisionDecisions = map[string]string{
	"edr-agent-linux-amd64-ebpf": "中身で決める（配っている方が防御版で版落ちでなければ残す / preserve.go）",
}

func TestEveryNameWrittenByTwoPathsHasADecision(t *testing.T) {
	t.Skip("公開版は配布物を作るワークフローの一部を同梱しない")
	root := filepath.Join("..", "..", "..")

	baked := namesBakedByImage(t, filepath.Join(root, "server", "Dockerfile"))
	shipped := namesCommittedByWorkflows(t, filepath.Join(root, ".github", "workflows"))
	// 2026-12-15 から、強制版はワークフローではなくリリースの組み立てが焼いて
	// 一式に入れる（イメージの物を上書きする）。書き込む経路としては同じ数え方をする。
	for n := range namesBuiltForRelease(t, forcedBuildScript) {
		shipped[n] = true
	}

	// **走査が何も見つけなければ、この検査は常に緑を返します。** 床を置きます。
	if len(baked) < 5 {
		t.Fatalf("Dockerfile から %d 名しか読めませんでした。走査が壊れています", len(baked))
	}
	if len(shipped) < 2 {
		t.Fatalf("ワークフローから %d 名しか読めませんでした。走査が壊れています", len(shipped))
	}

	var collisions []string
	for n := range baked {
		if shipped[n] {
			collisions = append(collisions, n)
		}
	}
	sort.Strings(collisions)

	for _, n := range collisions {
		if _, ok := collisionDecisions[n]; !ok {
			t.Errorf("%s は 2 つの経路が書き込みますが、どちらが勝つかが決まっていません。\n"+
				"  イメージ: server/Dockerfile\n"+
				"  別経路  : .github/workflows/*（downloads/ へ commit）か scripts/release/build-forced.sh\n"+
				"  Seed は既定で「イメージを正」とするので、放っておくと別経路の成果が"+
				"api の起動のたびに消えます。", n)
		}
	}
	for n := range collisionDecisions {
		if !baked[n] || !shipped[n] {
			t.Errorf("%s は決定表にありますが、もう衝突していません（baked=%v shipped=%v）。"+
				"表から消してください —— 守る理由の無い名前が残ると、次に読む人が"+
				"誤った前提を置きます", n, baked[n], shipped[n])
		}
	}
}

var (
	reBakedOut = regexp.MustCompile(`-o\s+/downloads/([A-Za-z0-9._-]+)`)
	reBakedCp  = regexp.MustCompile(`cp\s+\S+\s+/downloads/([A-Za-z0-9._-]+)`)
	reShipped  = regexp.MustCompile(`downloads/(edr-[A-Za-z0-9._-]+)`)
	reForced   = regexp.MustCompile(`go build .*-o\s+(edr-[A-Za-z0-9._-]+)`)
)

// forcedBuildScript は、配る強制版を焼くスクリプト（scripts/release/prepare-remote.sh が呼ぶ）。
var forcedBuildScript = filepath.Join("..", "..", "..", "scripts", "release", "build-forced.sh")

// namesBuiltForRelease は、リリースの組み立てが焼いて一式に入れる名前（build-forced.sh の
// `go build … -o <名前>`。行継続は繋いで読む）を返します。
func namesBuiltForRelease(t *testing.T, script string) map[string]bool {
	t.Helper()
	code, err := srcscan.ReadCodeOf(script)
	if err != nil {
		t.Fatalf("%s を読めません: %v", script, err)
	}
	code = strings.ReplaceAll(code, "\\\n", " ")
	out := map[string]bool{}
	for _, m := range reForced.FindAllStringSubmatch(code, -1) {
		out[m[1]] = true
	}
	if len(out) < 2 {
		t.Fatalf("%s から %d 名しか読めませんでした。走査が壊れています", script, len(out))
	}
	return out
}

func namesBakedByImage(t *testing.T, dockerfile string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(dockerfile)
	if err != nil {
		t.Fatalf("Dockerfile を読めません: %v", err)
	}
	out := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue // 注記の中の例を数えない
		}
		for _, re := range []*regexp.Regexp{reBakedOut, reBakedCp} {
			for _, m := range re.FindAllStringSubmatch(line, -1) {
				out[strings.TrimSuffix(m[1], ".sha256")] = true
			}
		}
	}
	return out
}

func namesCommittedByWorkflows(t *testing.T, dir string) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ワークフローを読めません: %v", err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		for _, line := range strings.Split(srcscan.Code(b), "\n") {
			tr := strings.TrimSpace(line)
			if strings.HasPrefix(tr, "#") {
				continue
			}
			// commit する経路だけを数えます。読むだけの参照は衝突しません。
			if !strings.Contains(tr, "git add") && !strings.Contains(tr, "cp ") {
				continue
			}
			for _, m := range reShipped.FindAllStringSubmatch(tr, -1) {
				n := strings.TrimSuffix(m[1], ".sha256")
				if n == "edr-agent-linux" || strings.HasSuffix(n, "-") {
					continue // glob の断片
				}
				out[n] = true
			}
		}
	}
	return out
}
