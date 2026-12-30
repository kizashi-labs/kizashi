package rules

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// TestBeaconExcludeReachesEveryRuleEngineService は配線を守る検査で、
// コードは見ていない。
//
// 2026-09-05 の #1008 と同じ形。`.env` に書いても、compose がそのサービスの
// environment に並べない限りコンテナには入らない ——
// **設定した側からは「書いたのに効かない」としか見えない。**
//
// ビーコン検知に固有の事情がもう一つある: **rule engine は api と detection の
// 両方に載っている。** 片方だけに渡すと、同じイベントが片側でだけ弾かれ、
// 「除外したのにアラートが出続ける」という、より読みにくい形になる。
//
// 判定の作り: サービスを一覧で固定せず、**rules.NewBeaconDetector を組み立てる
// cmd/* を洗い出して、その全部に環境変数を要求する**。固定すると、3 つ目の
// サービスが rule engine を持ったときに更新漏れですり抜ける。
func TestBeaconExcludeReachesEveryRuleEngineService(t *testing.T) {
	root := repoRootFromRulesPkg(t)

	// 1) rule engine（＝ビーコン検知器）を持つ cmd を洗い出す。
	//    NewRuleEngine 経由で組まれるので、そちらの構築を見る。
	cmds, err := filepath.Glob(filepath.Join(root, "server", "cmd", "*", "main.go"))
	if err != nil || len(cmds) == 0 {
		t.Fatalf("server/cmd/*/main.go が見つかりません: %v", err)
	}
	var services []string
	for _, c := range cmds {
		b, err := os.ReadFile(c)
		if err != nil {
			t.Fatalf("読み込みに失敗: %s: %v", c, err)
		}
		src := string(b)
		if strings.Contains(src, "rules.NewRuleEngine(") ||
			strings.Contains(src, "rules.NewBeaconDetector(") {
			services = append(services, filepath.Base(filepath.Dir(c)))
		}
	}
	if len(services) == 0 {
		t.Fatal("rule engine を組み立てる cmd が1つも無い。" +
			"構築ごと消えたなら、この検査も一緒に見直すこと")
	}

	b, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("docker-compose.yml の読み込みに失敗: %v", err)
	}
	// **改行は \n に正規化する。** CRLF のまま行頭判定すると Windows だけ
	// 別の答えを出す（CI は Linux なので永久に緑になる）。
	compose := strings.ReplaceAll(srcscan.Code(b), "\r\n", "\n")

	for _, svc := range services {
		env := composeServiceBlock(t, compose, svc)
		for _, name := range []string{beaconExcludeEnv, beaconExcludeImagesEnv} {
			if !strings.Contains(env, name+":") {
				t.Errorf("docker-compose.yml の %s サービスが %s を渡していない。"+
					"rule engine を持つのに環境変数が届かないので、"+
					"`.env` に書いても除外は効かない", svc, name)
			}
		}
	}
}

// composeServiceBlock は compose から1サービスのブロックを切り出す。
func composeServiceBlock(t *testing.T, compose, service string) string {
	t.Helper()
	start := strings.Index(compose, "\n  "+service+":")
	if start < 0 {
		t.Fatalf("docker-compose.yml に %s サービスが無い", service)
	}
	rest := compose[start+1:]
	if next := regexp.MustCompile(`(?m)^  [a-z0-9_-]+:`).FindStringIndex(rest[1:]); next != nil {
		rest = rest[:next[0]+1]
	}
	return rest
}

// repoRootFromRulesPkg は `.../server/internal/detection/rules` から
// リポジトリ直下を返す。
func repoRootFromRulesPkg(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("作業ディレクトリの取得に失敗: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "docker-compose.yml")); err != nil {
		t.Skipf("compose ファイルが同梱されていないためスキップします: %v", err)
	}
	return root
}
