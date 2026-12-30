package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **焼き込む側と渡す側の、両端が繋がっていること。**
//
// この行は片側だけ直しても意味を持ちません。**同じ穴が2回、逆向きに開いて
// います:**
//
//	VERSION      `ARG VERSION` の宣言漏れ。渡していたのに使われず、
//	             **全エージェントが 0.1.0 を名乗っていた**
//	             （server/Dockerfile の agent-builder のコメントに顛末あり）
//	GIT_COMMIT   受け側 (`-X main.Commit=${GIT_COMMIT}`) はあるのに、
//	             **ローカル/EC2 ビルドが渡していない**。稼働中の api は
//	             `version=1.4.10 commit=unknown` と言う（2026-09-06 実測）
//
// ## これが無いと何が起きるか
//
// 2026-09-06、通知の修正を配備するのに**イメージの中の文字列を数えて**
// 「このイメージはどのコミット由来か」を推定しました。タグは `1.4.2` と
// 表示されていたのに中身は新しく、**別のセッションがタグを付け替えて
// いました。** `commit=<sha>` の1行があれば、その往復は全部不要でした。
//
// **測り方を工夫する前に、測れるようにする。**
//
// ## 範囲
//
// 版数・コミットの受け側があるのは `cmd/api` だけです（`cmd/ingestion` と
// `cmd/detection` は変数を宣言しておらず、Dockerfile も `-ldflags="-s -w"`
// のみ）。ここで縛るのは api の経路だけで、他に名乗らせるかは別の判断です。

func repoFile(t *testing.T, parts ...string) string {
	t.Helper()
	p := filepath.Join(append([]string{"..", "..", ".."}, parts...)...)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%s を読めません: %v", p, err)
	}
	return string(b)
}

// ldflagsInjectedArgs は Dockerfile が `-X main.X=${NAME}` で使う名前のうち、
// **build-arg として外から来るもの**を返す。
//
// 同じ `RUN` の中で組み立てたシェル変数は除きます。実際に
// `AGENT_VERSION="${VERSION:-...}"` という形があり、**最初これを ARG と
// 誤認して偽陽性を出しました。** `AGENT_VERSION` は宣言済みの `VERSION` から
// 導かれるので、宣言も受け渡しも要りません。
func ldflagsInjectedArgs(dockerfile string) []string {
	shellAssigned := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*(?:RUN\s+)?([A-Z_]+)=`).
		FindAllStringSubmatch(dockerfile, -1) {
		shellAssigned[m[1]] = true
	}

	re := regexp.MustCompile(`-X main\.[A-Za-z]+=\$\{([A-Z_]+)`)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllStringSubmatch(dockerfile, -1) {
		if seen[m[1]] || shellAssigned[m[1]] {
			continue
		}
		seen[m[1]] = true
		out = append(out, m[1])
	}
	return out
}

// **使っている ARG は宣言されていること。** これが VERSION で起きた事故です
// —— 宣言が無いと Docker は `${VERSION}` を**空に展開し、黙って落とします。**
func TestEveryStampedArgIsDeclared(t *testing.T) {
	df := repoFile(t, "server", "Dockerfile")

	used := ldflagsInjectedArgs(df)
	if len(used) == 0 {
		t.Fatal("`-X main.X=${ARG}` を1つも見つけられていません。" +
			"**違反が無いのではなく、走査が届いていない可能性があります**")
	}

	for _, arg := range used {
		if !regexp.MustCompile(`(?m)^ARG ` + arg).MatchString(df) {
			t.Errorf("Dockerfile が `${%s}` を ldflags で使っているのに "+
				"`ARG %s` を宣言していません。**Docker は空に展開して黙って"+
				"落とします** —— VERSION で実際に起き、全エージェントが "+
				"0.1.0 を名乗っていました", arg, arg)
		}
	}
}

// **使っている ARG は、配布経路が渡していること。**
//
// 受け側だけあっても、渡す側が無ければ既定値のままです。`GIT_COMMIT` が
// まさにそれで、`commit=unknown` のまま出荷されていました。
func TestEveryStampedArgIsSuppliedByTheReleasePath(t *testing.T) {
	t.Skip("公開版は docker.yml を同梱しない")
	df := repoFile(t, "server", "Dockerfile")
	wf := srcscan.Code([]byte(repoFile(t, ".github", "workflows", "docker.yml")))

	for _, arg := range ldflagsInjectedArgs(df) {
		if !strings.Contains(wf, arg+"=") {
			t.Errorf("docker.yml が `%s` を build-args で渡していません。"+
				"**受け側だけあっても既定値のままになります** —— "+
				"`commit=unknown` がそれでした", arg)
		}
	}
}

// **手元で焼く手順にも書いてあること。**
//
// 配備されるイメージは、実際には `docker.yml`（手動 dispatch）ではなく
// **手元 / EC2 の `docker build` から出ています。** 2026-09-06 に EC2 へ
// 載った api は3つとも手元ビルドで、**全部 `commit=unknown` でした。**
// 渡す側が CI にしか無いと、いちばん使う経路が計装されません。
func TestTheRunbookBuildPassesTheStamp(t *testing.T) {
	t.Skip("公開版は運用の手順書を同梱しない")
	// ランブックは Markdown。注記（<!-- -->）だけを落とし、`--build-arg` の継続行は残す。
	doc := srcscan.CodeOf("対応系の実地検証ランブック.md", []byte(repoFile(t, "docs", "ops", "対応系の実地検証ランブック.md")))

	cmds := serverBuildCommands(doc)

	// **正の対照。** 最初この検査は行ごとに見ており、`\` で折り返した
	// 途端に `docker build` と `server/Dockerfile` が別の行になって
	// **何も見なくなりました** —— しかも緑のままでした。壊して確かめた
	// ときに変異が当たらず、そこで気づきました。
	// **「違反 0 件」と「1つも見ていない」は同じ形をしています。**
	if len(cmds) < 2 {
		t.Fatalf("ランブックから server/Dockerfile のビルドを %d 個しか"+
			"拾えていません（下限 2）。**違反が無いのではなく、走査が"+
			"届いていない可能性があります**", len(cmds))
	}

	for _, c := range cmds {
		if !strings.Contains(c, "GIT_COMMIT") {
			t.Errorf("ランブックの手元ビルドが GIT_COMMIT を渡していません:\n  %s\n"+
				"**この手順で焼いたイメージは `commit=unknown` と名乗り、"+
				"どのコミット由来かを中身から推定する羽目になります**", c)
		}
	}
}

// serverBuildCommands は `server/Dockerfile` を焼く `docker build` を返す。
//
// **`\` の行継続を繋いでから見ます。** 折り返した瞬間に見えなくなる検査は、
// 折り返した人にも気づかれません。
func serverBuildCommands(doc string) []string {
	joined := regexp.MustCompile(`\\\s*\n\s*`).ReplaceAllString(doc, " ")
	var out []string
	for _, line := range strings.Split(joined, "\n") {
		if strings.Contains(line, "docker build") &&
			strings.Contains(line, "server/Dockerfile") {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}
