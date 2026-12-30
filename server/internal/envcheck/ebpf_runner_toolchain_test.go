package envcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ─── eBPF のビルドをセルフホストへ退避できる条件 ───────────────────────────
//
// `agent-ebpf.yml` は `vars.CI_RUNNER_EBPF` でセルフホストへ退避できる。
// **退避できる形になっている以上、ランナー image に道具が無ければ落ちる** ——
// しかも落ちるのは変数を設定した運用者ではなく、その後の全ビルドになる。
//
// ★**ランナーは `USER runner`（uid 1001）で動き、sudo が入っていない。**
// だからジョブ側で `apt-get install` はできない。道具は image に焼く以外にない。
// この検査は、その 2 つ（退避できる形／image に道具がある）が噛み合っていることを
// 留める。

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	path := filepath.Join(repoRoot(t), filepath.FromSlash(rel))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s を読めません: %v", rel, err)
	}
	return string(b)
}

// readRepoCode は readRepoFile と同じ場所を、注記を落として読みます（srcscan）。
// 「この行が在ること」を見る照合はこちらを使う —— 注記に同じ文字列があっても
// 満たされないように（台帳 P4-22）。readRepoFile は YAML を構文として読む呼び出しが
// あるので（行頭が `--` の行まで落ちると中身が変わる）、そのまま残す。
func readRepoCode(t *testing.T, rel string) string {
	t.Helper()
	code, err := srcscan.ReadCode(filepath.Join(repoRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("%s を読めません: %v", rel, err)
	}
	return code
}

// 実行される行だけを見る（コメントは外す）。**この落とし穴を説明している
// コメント自身に当たって緑を返した前例がある**（2026-10-27、agentdist の
// ワークフロー検査）。
func liveLines(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

// aptInstallArgs は、`apt-get install` に渡している引数だけを 1 つに繋いで返します。
//
// 行継続（末尾の `\`）を辿り、**次の `&&` で止めます。** 止めないと同じ `RUN` の
// 後続（`&& clang --version` など）まで拾ってしまい、apt の引数から `clang` を
// 抜く変異を捕まえられません（実測 2026-10-28。この検査で 3 度目の絞り込み）。
// **`apt-get install` は複数あります**（素の層と eBPF の層）。最初の 1 つだけを
// 見ると、既存の層の引数で判定して健全な木でも落ちます（実測 2026-10-28）。
// すべての invocation を拾って繋ぎます。
func aptInstallArgs(live []string) string {
	var out []string
	collecting := false
	for _, line := range live {
		body := line
		if !collecting {
			i := strings.Index(line, "apt-get install")
			if i < 0 {
				continue
			}
			collecting = true
			body = line[i+len("apt-get install"):]
		}
		if j := strings.Index(body, "&&"); j >= 0 {
			out = append(out, body[:j])
			collecting = false
			continue
		}
		out = append(out, body)
		if !strings.HasSuffix(strings.TrimSpace(line), `\`) {
			collecting = false
		}
	}
	return strings.Join(out, " ")
}

// hasToken は、空白で区切られた語として現れるかを見ます。`clang` が
// `clang-format` に当たる、のような取り違えを避けるため。
func hasToken(s, token string) bool {
	for _, f := range strings.Fields(s) {
		if strings.Trim(f, `\`) == token {
			return true
		}
	}
	return false
}

func TestTheEbpfBuildCanOnlyMoveToARunnerThatHasTheToolchain(t *testing.T) {
	wf := readRepoCode(t, ".github/workflows/agent-ebpf.yml")

	// 走査が空振りしたまま緑を返さないための床。
	if !strings.Contains(wf, "-o edr-agent-linux-amd64-ebpf") {
		t.Fatal("agent-ebpf.yml に eBPF 版を建てる行がありません。走査が壊れています")
	}

	movable := strings.Contains(wf, "vars.CI_RUNNER_EBPF")
	if !movable {
		t.Skip("agent-ebpf.yml はセルフホストへ退避できない形なので、この検査は当たりません")
	}

	// ★**走査の対象を 2 度狭めた。** 最初はファイル全体を見ていたので
	// **この落とし穴を説明している自分のコメントに当たった**。次に実行行だけに
	// したが、まだ `clang --version`（確認の行）に当たり、`apt-get install` から
	// `clang` を抜く変異を捕まえなかった。いまは **apt に渡している引数だけ**を
	// 見る。同じ型の読み違いを 1 セッションで 2 度やっている —— 走査は、
	// 「守りたい性質を表している行」まで絞ること。
	live := liveLines(readRepoFile(t, "deploy/ci-runner/Dockerfile"))
	installed := aptInstallArgs(live)
	if installed == "" {
		t.Fatal("Dockerfile に apt-get install の行がありません。走査が壊れています")
	}

	// image に要る道具。`gcc` / `make` / `git` は既存の層に入っている。
	//
	// ★`libssl-dev` は実測で足した（2026-10-28）。bpftool の既定枝が署名機能
	// （`src/sign.c`）を持つようになり、`openssl/opensslv.h` が無くて
	// `make` が落ちた。**GitHub ホストでは気づけない** —— あちらの image は
	// OpenSSL の開発ヘッダを最初から持っているので同じ `make` が通る。
	// この一覧が「ワークフローと同じ並び」であることより、**この image で
	// 実際に建つこと**が優先する。
	for _, pkg := range []string{"clang", "llvm", "libbpf-dev", "libelf-dev", "zlib1g-dev", "pkg-config", "libssl-dev"} {
		if !hasToken(installed, pkg) {
			t.Errorf("退避できる形なのに、ランナー image が %q を入れていません。"+
				"ジョブ側では sudo が無いので入れられません（deploy/ci-runner/Dockerfile の apt-get install）", pkg)
		}
	}
	// bpftool は apt では入らないので、ソースから建てて install している行を見る。
	built := false
	for _, line := range live {
		if strings.Contains(line, "install") && strings.Contains(line, "bpftool") {
			built = true
		}
	}
	if !built {
		t.Error("ランナー image が bpftool を入れていません（ソースから建てて install する行がありません）。" +
			"vmlinux.h を作れないので eBPF を生成できません")
	}

	// ★**sudo に依存する行が、セルフホストでも通る経路に無いこと。**
	// ランナーに sudo は入っていないので、残っているとそこだけで落ちる。
	// `RUNNER_ENVIRONMENT` で分岐した GitHub ホスト側は対象外。
	var bare []string
	inGitHubHostedBranch := false
	for _, line := range liveLines(wf) {
		switch {
		case strings.Contains(line, `"${RUNNER_ENVIRONMENT:-github-hosted}" = "self-hosted"`):
			inGitHubHostedBranch = false
		case line == "else":
			inGitHubHostedBranch = true
		case line == "fi":
			inGitHubHostedBranch = false
		}
		if inGitHubHostedBranch {
			continue
		}
		if strings.HasPrefix(line, "sudo ") || strings.Contains(line, " sudo ") {
			bare = append(bare, line)
		}
	}
	if len(bare) > 0 {
		t.Errorf("セルフホストでも通る経路に sudo が残っています。"+
			"ランナーは uid 1001 で動き sudo が入っていないので、ここで落ちます:\n  %s",
			strings.Join(bare, "\n  "))
	}
}

// 変異で確かめるための対（この検査自身が当たっていることの確認）。
// Dockerfile から clang を抜けば上が落ちる、という関係を明示しておく。
func TestTheToolchainGateLooksAtTheRightFiles(t *testing.T) {
	if s := readRepoCode(t, "deploy/ci-runner/Dockerfile"); !strings.Contains(s, "USER runner") {
		t.Error("ランナーが非 root で動く前提が崩れています。この検査の理由を読み直してください")
	}
	if s := readRepoCode(t, ".github/workflows/agent-ebpf.yml"); !strings.Contains(s, "runs-on:") {
		t.Fatal("agent-ebpf.yml に runs-on がありません。走査が壊れています")
	}
}
