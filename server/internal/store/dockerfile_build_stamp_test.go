package store_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// サーバの 3 サービス（api / ingestion / detection）は、どの Dockerfile で焼いても
// 自分のコミットを持ち、イメージのラベルにも出す。
//
// 2026-10-26 実測: 検証環境で api だけ作り直す反映が 4 回続き、ingestion は 4 日・
// detection は 11 日前の世代のまま動いていた。#1615 の修正（取り込みの image_path・
// ビーコンの SSM 除外）はその 2 つが持つもので、端末へ配った後も効いていなかった。
// どのサービスも healthy で、世代を確かめる手段がタグ（付け替えられる）しかなかった。
//
// 同じ調査で deploy/docker/server.Dockerfile が `-X main.version`（小文字）を
// 焼いていたことも分かった。server の main パッケージにあるのは大文字の Version で、
// 存在しないシンボルへの -X はリンカが**黙って捨てる**。
func TestServerDockerfilesStampCommit(t *testing.T) {
	root := filepath.Join("..", "..", "..")

	cases := []struct {
		rel     string
		builds  []string // 焼くコマンド（./cmd/<name>）。SERVICE で 1 本化しているものは ${SERVICE}
		targets int      // org.opencontainers.image.revision を出す実行用ステージの数
	}{
		{filepath.Join("server", "Dockerfile"), []string{"./cmd/api/", "./cmd/ingestion/", "./cmd/detection/"}, 3},
		{filepath.Join("deploy", "docker", "server.Dockerfile"), []string{"./cmd/${SERVICE}"}, 1},
	}

	// `RUN ... go build ... -o ... ./cmd/x` の 1 命令（行継続を畳んだもの）を切り出す。
	// 行継続（\ + 改行）は先に畳んでから行頭の RUN を拾う。継続ごと正規表現で
	// 取ろうとすると、先頭の [^\n]* が行末の \ まで食べて「継続 0 回」で一致が
	// 確定し、1 行目しか取れない（RE2 は先勝ちの意味論）。
	runRe := regexp.MustCompile(`(?m)^RUN .*$`)

	for _, c := range cases {
		t.Run(c.rel, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join(root, c.rel)) //nolint:gosec // fixed repo-relative path
			if err != nil {
				t.Fatalf("read %s: %v", c.rel, err)
			}
			src := strings.ReplaceAll(srcscan.Code(b), "\r\n", "\n")

			runs := runRe.FindAllString(strings.ReplaceAll(src, "\\\n", " "), -1)
			for _, target := range c.builds {
				var found string
				for _, r := range runs {
					if strings.Contains(r, "go build") && strings.Contains(r, target) {
						found = r
						break
					}
				}
				if found == "" {
					t.Errorf("%s: %s を焼く RUN が見つからない（この試験の前提が崩れた）", c.rel, target)
					continue
				}
				// 小文字の main.version はエージェント（agent/cmd）の変数名で、server の
				// main には無い。サーバのビルドの命令の中でだけ見る。
				if strings.Contains(found, "-X main.version") {
					t.Errorf("%s: %s のビルドが `-X main.version`（小文字）を焼いている。リンカに捨てられる。main.Version を使う", c.rel, target)
				}
				for _, want := range []string{"-X main.Commit=${GIT_COMMIT}", "-X main.Version=", "-X main.BuildDate="} {
					if !strings.Contains(found, want) {
						t.Errorf("%s: %s のビルドが %q を焼いていない", c.rel, target, want)
					}
				}
			}

			if n := strings.Count(src, "LABEL org.opencontainers.image.revision=$GIT_COMMIT"); n < c.targets {
				t.Errorf("%s: revision ラベルが %d ステージ（%d 必要）。scripts/service-build-drift.sh が世代を読めない", c.rel, n, c.targets)
			}
		})
	}
}
