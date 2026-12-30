package envcheck

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// ─── セルフホストランナーのメモリ収支 ─────────────────────────────────────
//
// `deploy/ci-runner/compose.yml` のコメントと README は、**足し算で**台数を
// 決めている:
//
//	ホスト 7.8GB / 常駐 5.75GB（runner 3g + light 768m + slow 768m
//	                            + postgres 1g + nats 256m）
//	→ もう 1 台 3g を常駐させると 8.25GB で足りない
//
// この算数は prose では守れません。**実際に超えたときに出るのはエンジンごと
// 落ちる類の壊れ方**で（重いランナーのコメントが書いている「go build ./... が
// Docker Desktop ごと落とした前例」）、compose の文面からは分かりません。
//
// だから「常駐（`profiles:` の無いサービス）の mem_limit の合計」を床で留めます。
// `runner-ebpf` は 2.5g を要りますが常駐しない —— profile を外す変更は、この
// 検査が落とします。

// hostMemoryMB は、このランナーを載せている機械の実装容量（実測 7.8GB）。
// compose.yml と README が同じ数字で算数している。
const hostMemoryMB = 7_987 // 7.8GiB

// residentBudgetMB は、常駐サービスに許す合計。
//
// ホストの全量ではなく、**eBPF のビルドのために空けておく分を引いた値**に
// しています。`runner-ebpf`（既定 2.5g）を上げるとき重いランナー（3g）を
// 止める運用なので、`常駐合計 - 3g + 2.5g` がホストに収まることが条件。
// 常駐合計 5.75GB ならそのときの実効は 5.25GB で、ホストに 2.5GB 以上残る。
//
// 6.0GB を床にしておくと、いまの 5.75GB から 256MB の余地がある一方、
// もう 1 台 768m を常駐させれば超える。
const residentBudgetMB = 6 * 1024

type composeFile struct {
	Services map[string]struct {
		MemLimit string   `yaml:"mem_limit"`
		Profiles []string `yaml:"profiles"`
		Env      struct {
			Labels string `yaml:"RUNNER_LABELS"`
		} `yaml:"environment"`
	} `yaml:"services"`
	Volumes map[string]any `yaml:"volumes"`
}

func loadComposeFile(t *testing.T) composeFile {
	t.Helper()
	var c composeFile
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "deploy/ci-runner/compose.yml")), &c); err != nil {
		t.Fatalf("compose.yml を読めません: %v", err)
	}
	if len(c.Services) == 0 {
		t.Fatal("compose.yml に services がありません。走査が壊れています")
	}
	return c
}

// parseMemMB は compose の mem_limit を MB で返します。
//
// `${EBPF_RUNNER_MEM:-2560m}` のような**既定値つきの変数参照**も読みます ——
// 上げられる口を残したまま、既定が収支に合っていることを確かめたいので。
func parseMemMB(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, nil // 上限なし。合計には足さない（下で別に落とす）
	}
	if strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}") {
		inner := s[2 : len(s)-1]
		i := strings.Index(inner, ":-")
		if i < 0 {
			return 0, fmt.Errorf("既定値の無い変数参照です: %s", raw)
		}
		s = inner[i+2:]
	}
	mult := 1
	switch {
	case strings.HasSuffix(s, "g"), strings.HasSuffix(s, "G"):
		mult, s = 1024, s[:len(s)-1]
	case strings.HasSuffix(s, "m"), strings.HasSuffix(s, "M"):
		mult, s = 1, s[:len(s)-1]
	default:
		return 0, fmt.Errorf("単位が読めません: %s", raw)
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("数が読めません: %s", raw)
	}
	return n * mult, nil
}

func TestResidentRunnersFitTheHostMemoryBudget(t *testing.T) {
	c := loadComposeFile(t)

	resident := 0
	var lines []string
	for name, svc := range c.Services {
		mb, err := parseMemMB(svc.MemLimit)
		if err != nil {
			t.Errorf("%s の mem_limit: %v", name, err)
			continue
		}
		// ★**上限の無いサービスを作らない。** 1 つでも無制限があると、
		// 収支の計算そのものが意味を失う（重いランナーのコメントが書いている
		// 「エンジンではなくジョブが OOM で死ぬようにする」が成り立たない）。
		if mb == 0 {
			t.Errorf("%s に mem_limit がありません。上限の無いサービスが 1 つあると、"+
				"この収支の計算は意味を失います（compose.yml の runner のコメント）", name)
			continue
		}
		if len(svc.Profiles) > 0 {
			lines = append(lines, fmt.Sprintf("  %-14s %5d MB  (profile %v・常駐しない)", name, mb, svc.Profiles))
			continue
		}
		resident += mb
		lines = append(lines, fmt.Sprintf("  %-14s %5d MB", name, mb))
	}

	if resident > residentBudgetMB {
		t.Errorf("常駐サービスの mem_limit の合計が %d MB で、予算 %d MB を超えています"+
			"（ホスト %d MB）。\n%s\n"+
			"eBPF のビルド用に空けておく分が無くなります —— `runner-ebpf` を上げるときは\n"+
			"重いランナーを止める運用で、その差分が収まることが条件です。\n"+
			"台数を増やすなら profile へ回すか、既存の上限を下げてください\n"+
			"（deploy/ci-runner/README.md の「メモリの収支」）",
			resident, residentBudgetMB, hostMemoryMB, strings.Join(lines, "\n"))
	}
}

// eBPF のビルドを受けるサービスが、**その仕事に足る形で、かつ常駐しない**こと。
//
// どちらも外れると静かに壊れます ——
//   - profile を外す → 常駐合計が予算を超え、上の検査が落ちる（こちらは鳴る）
//   - サイズを `runner-slow` 並みに下げる → OOM kill。ワークフローの
//     `::error::` は効かず、ログが唐突に途切れるだけ
func TestTheEbpfRunnerIsSizedForABuildAndDoesNotStayResident(t *testing.T) {
	c := loadComposeFile(t)

	const label = "edr-selfhosted-ebpf"
	var name string
	for n, svc := range c.Services {
		if strings.TrimSpace(svc.Env.Labels) == label {
			name = n
			break
		}
	}
	if name == "" {
		t.Fatalf("RUNNER_LABELS が %q のサービスがありません。"+
			"eBPF のビルドの行き先が compose.yml に無いことになります", label)
	}
	svc := c.Services[name]

	if len(svc.Profiles) == 0 {
		t.Errorf("%s に profiles がありません。素の `up -d` で 2.5g が常駐し、"+
			"ホスト 7.8GB に対して常駐合計が予算を超えます"+
			"（deploy/ci-runner/README.md の「メモリの収支」）", name)
	}

	mb, err := parseMemMB(svc.MemLimit)
	if err != nil {
		t.Fatalf("%s の mem_limit: %v", name, err)
	}

	// `runner-slow`（768m）は「純 Python で go test を回さない」前提の値。
	// eBPF のビルドは clang × 8 本 ＋ agent 本体の go build なので、
	// そこを下回っていたら**サイズの理由ごと取り違えている**。
	var slow int
	for _, s := range c.Services {
		if strings.TrimSpace(s.Env.Labels) == "edr-selfhosted-slow" {
			if v, err := parseMemMB(s.MemLimit); err == nil {
				slow = v
			}
		}
	}
	if slow == 0 {
		t.Fatal("edr-selfhosted-slow のサービスが見つかりません。走査が壊れています")
	}
	if mb <= slow {
		t.Errorf("%s の mem_limit が %d MB で、runner-slow の %d MB 以下です。"+
			"あちらの値は「Mutation Harness は純 Python で go test を回さない」という"+
			"理由で選ばれたもので、eBPF のビルド（clang × 8 本 ＋ agent 本体の go build）"+
			"には足りません。落ち方は OOM kill で、ワークフローの ::error:: は効きません",
			name, mb, slow)
	}

	// 上げる口が残っていること。最初の実走が最初の実測なので、足りなかったときに
	// compose.yml を編集せずに上げられる形にしてある。
	if !strings.Contains(svc.MemLimit, ":-") {
		t.Errorf("%s の mem_limit (%q) が環境変数で上げられません。"+
			"2.5g は実測ではなく見積もりなので、`EBPF_RUNNER_MEM` で上げられる形を保つこと",
			name, svc.MemLimit)
	}
}
