package agentdist

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/updater"

	"github.com/edr-platform/server/internal/srcscan"
)

// ─── 守った名前と、署名済みの置き場の入れ替え ────────────────────────────
//
// #1639 は「配布中の LSM 強制版を、起動のたびにイメージの複製で潰さない」を入れた。
// **その守りと、ビルドと配布を分ける仕組み（Place / promote）が噛み合っていなかった。**
//
// 実測 (2026-10-27、この検査を入れる前):
//
//	promote 後 → Deliverable=false
//	           mismatched=[edr-agent-linux-amd64-ebpf]
//	           written=[edr-agent-linux-arm64 release.json release.json.sig]
//
// promote は守った本体を飛ばすのに、置き場の `release.json` と `.sig` は入れる。
// 一覧は**飛ばした本体**のダイジェストを載せているので、入れ替えた瞬間に配布中の
// 一式が一致しなくなり、**人が再署名するまで全端末の更新が止まる**。

// cpBin は Go のバイナリをそのまま写します（write は文字列用）。
func cpBin(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

const ebpfName = "edr-agent-linux-amd64-ebpf"

// servedWithEnforcing は「別ワークフローが置いた強制版を、署名済みで配っている」
// 配布ディレクトリと、同じ名前に通常版を持つイメージを作ります。
func servedWithEnforcing(t *testing.T, servedVersion string) (srcDir, dstDir string) {
	t.Helper()
	dstDir, srcDir = t.TempDir(), t.TempDir()

	cpBin(t, buildTiny(t, "ebpf,prevention", "1.4.26"), filepath.Join(dstDir, ebpfName))
	write(t, filepath.Join(dstDir, "edr-agent-linux-arm64"), "old-arm64")
	signDir(t, dstDir, servedVersion)
	if st := CheckManifest(dstDir, servedVersion); !st.Deliverable() {
		t.Fatalf("前提: 配れる状態のはず: %s", st.Reason())
	}

	cpBin(t, buildTiny(t, "ebpf", "1.4.26"), filepath.Join(srcDir, ebpfName))
	write(t, filepath.Join(srcDir, "edr-agent-linux-arm64"), "new-arm64")
	return srcDir, dstDir
}

// ★ 署名してから入れ替えるまでを通しで回し、**入れ替えた後も配れる**こと。
//
// これが落ちると、作り直して署名するたびに自動更新が止まります。
func TestPromotingAStagedSetKeepsTheServedSetDeliverable(t *testing.T) {
	srcDir, dstDir := servedWithEnforcing(t, "1.4.23")

	held, err := Place(srcDir, dstDir, "1.4.26")
	if err != nil {
		t.Fatal(err)
	}
	if held.Mode != PlaceHeld {
		t.Fatalf("Mode = %s, want %s", held.Mode, PlaceHeld)
	}

	// ★ 置き場には**配り続ける中身**（強制版）が入っていること。
	// イメージの弱い複製に署名すると、入れ替えで一致しなくなります。
	f, ok := readBuild(filepath.Join(held.StagedDir, ebpfName))
	if !ok {
		t.Fatal("置き場の本体が読めません")
	}
	if !f.enforcing {
		t.Errorf("置き場の %s が通常版です（tags=%q）。"+
			"署名する人が「配らない中身」に署名することになります", ebpfName, f.tags)
	}

	// 人が置き場に署名する
	signDir(t, held.StagedDir, "1.4.26")

	promoted, err := Place(srcDir, dstDir, "1.4.26")
	if err != nil {
		t.Fatal(err)
	}
	if promoted.Mode != PlacePromoted {
		t.Fatalf("Mode = %s, want %s", promoted.Mode, PlacePromoted)
	}

	st := CheckManifest(dstDir, "1.4.26")
	if !st.Deliverable() {
		t.Errorf("入れ替えた後に配れなくなりました: %s（mismatched=%v missing=%v）",
			st.Reason(), st.Mismatched, st.Missing)
	}

	// 守りも効いていること（入れ替えで防御を失っていない）
	after, ok := readBuild(filepath.Join(dstDir, ebpfName))
	if !ok || !after.enforcing {
		t.Errorf("配布中の %s が防御版でなくなりました（tags=%q）", ebpfName, after.tags)
	}
}

// この変更より前に署名された置き場（イメージの弱い複製に署名したもの）は、
// **入れ替えずに作り直す**こと。入れ替えると配れなくなるため。
func TestAStagedSetSignedAgainstTheWeakCopyIsNotPromoted(t *testing.T) {
	srcDir, dstDir := servedWithEnforcing(t, "1.4.23")

	// 旧実装と同じ置き場を手で作る: イメージの中身をそのまま置いて署名する
	stagedDir := filepath.Join(dstDir, StagedDirName, "1.4.26")
	if err := os.MkdirAll(stagedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Seed(srcDir, stagedDir); err != nil {
		t.Fatal(err)
	}
	signDir(t, stagedDir, "1.4.26")
	if st := CheckManifest(stagedDir, "1.4.26"); !st.Deliverable() {
		t.Fatalf("前提: 置き場は署名済みのはず: %s", st.Reason())
	}

	before, err := os.ReadFile(filepath.Join(dstDir, updater.ReleaseManifestName))
	if err != nil {
		t.Fatal(err)
	}

	p, err := Place(srcDir, dstDir, "1.4.26")
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode == PlacePromoted {
		t.Fatalf("入れ替えてしまいました。配布中の一式が一致しなくなります")
	}
	if p.Mode != PlaceHeld {
		t.Errorf("Mode = %s, want %s（作り直して再署名を待つ）", p.Mode, PlaceHeld)
	}

	// 配布中の一式は 1 バイトも変わらず、まだ配れること
	after, err := os.ReadFile(filepath.Join(dstDir, updater.ReleaseManifestName))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Error("配布中の一覧を書き換えました")
	}
	if st := CheckManifest(dstDir, "1.4.23"); !st.Deliverable() {
		t.Errorf("配布中の一式が配れなくなりました: %s", st.Reason())
	}

	// そして置き場は配布中のバイトで作り直され、古い署名は外れていること
	f, ok := readBuild(filepath.Join(p.StagedDir, ebpfName))
	if !ok || !f.enforcing {
		t.Errorf("置き場が作り直されていません（tags=%q）", f.tags)
	}
	if _, err := os.Stat(filepath.Join(p.StagedDir, updater.ReleaseManifestName)); !os.IsNotExist(err) {
		t.Error("中身を変えたのに古い一覧が残っています（署名済みに見えてしまう）")
	}
}

// ─── 実物の焼き方（指摘 2・3 の根）──────────────────────────────────────

// buildTinyUnstamped は `-X main.version` を渡さずに建てます。
// **これが 2026-10-27 までの agent-ebpf.yml の焼き方でした。**
func buildTinyUnstamped(t *testing.T, tags string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tinyunstamped")
	if err != nil {
		t.Fatal(err)
	}
	tinyMu.Lock()
	tinyDirs = append(tinyDirs, dir)
	tinyMu.Unlock()
	w := func(n, b string) {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("go.mod", "module tiny\n\ngo 1.21\n")
	w("main.go", "package main\n\nvar version = \"0.1.0\"\n\nfunc main() { _ = version }\n")
	out := filepath.Join(dir, "tiny")
	cmd := exec.Command("go", "build", "-ldflags", "-s -w", "-tags", tags, "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("この環境では Go のビルドができません（%v）: %s", err, b)
	}
	return out
}

// 版を焼かないと、**「版落ちなら譲る」判定が一度も通りません。**
//
// 実測 (2026-10-27): 版を焼かない強制版に対して、イメージ側が 1.4.99 でも
// keepsDestination は true を返していました（＝どれだけ古くても永久に保存される）。
// agent-ebpf.yml に `-X main.version` を入れたのはこれが理由です。
func TestAnUnstampedBuildCannotBeComparedByVersion(t *testing.T) {
	unstamped := buildTinyUnstamped(t, "ebpf,prevention")
	f, ok := readBuild(unstamped)
	if !ok {
		t.Fatal("buildinfo が読めません")
	}
	if f.version != "" {
		t.Fatalf("前提が崩れています: 版が読めました（%q）", f.version)
	}
	if !f.enforcing {
		t.Fatalf("前提が崩れています: enforcing でない（tags=%q）", f.tags)
	}
	// 版が読めないので比較できず、守る側へ倒れる（これ自体は安全側の既定）
	if !keepsDestination(buildTiny(t, "ebpf", "1.4.99"), unstamped) {
		t.Error("版が読めないときは守る側へ倒れるはずです")
	}
	// 版が焼けていれば、同じ状況で譲ること（＝焼けば判定が生きる）
	stamped := buildTiny(t, "ebpf,prevention", "1.4.26")
	if keepsDestination(buildTiny(t, "ebpf", "1.4.99"), stamped) {
		t.Error("版が焼けているなら、版落ちの強制版は譲るはずです")
	}
}

// buildCommandFor は、ワークフローの中で out を建てているコマンドを 1 行に
// 繋いで返します。
//
// ★**コメント行を外すこと。** 最初に書いた版は「ファイルのどこかに
// `-X main.version=` があるか」を見ていたので、**この落とし穴を説明している
// 自分のコメントに当たり**、`go build` から版を外す変異を捕まえませんでした
// （実測 2026-10-27）。走査の対象は、実際に走る行だけです。
//
// 行継続（末尾の `\`）も繋ぎます。実物のコマンドは 2 行に分かれています。
func buildCommandFor(t *testing.T, workflow, out string) string {
	t.Helper()
	b, err := os.ReadFile(workflow)
	if err != nil {
		t.Fatalf("%s を読めません: %v", workflow, err)
	}
	var joined []string
	var cur strings.Builder
	// 注記を落として見る（srcscan。台帳 P4-22）。下の `#` の選別と同じ働き
	for _, line := range strings.Split(srcscan.Code(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue // コメントは実行されません
		}
		if rest, cont := strings.CutSuffix(trimmed, `\`); cont {
			cur.WriteString(strings.TrimSpace(rest))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(trimmed)
		joined = append(joined, cur.String())
		cur.Reset()
	}
	for _, cmd := range joined {
		if strings.Contains(cmd, "go build") && strings.Contains(cmd, "-o "+out) {
			return cmd
		}
	}
	t.Fatalf("%s を建てる go build が %s に見つかりません。走査が壊れています", out, workflow)
	return ""
}

// ★**実物の焼き方を検査で留める。** `-X` は存在しないシンボルへ渡しても黙って
// 通るので、消えても誰も気づきません（watchdog で実際に踏んでいます）。
func TestTheEbpfWorkflowStampsTheAgentVersion(t *testing.T) {
	workflow := filepath.Join("..", "..", "..", ".github", "workflows", "agent-ebpf.yml")
	cmd := buildCommandFor(t, workflow, ebpfName)

	if !strings.Contains(cmd, "-X main.version=") {
		t.Errorf("agent-ebpf.yml の go build が `-X main.version=` を渡していません。\n"+
			"  端末は %q（agent/cmd/agent/main.go の既定値）を報告し、update-check が\n"+
			"  毎回同じファイルを提示し続けます。agentdist の保存判定も版を比較できず、\n"+
			"  「配っている防御版が版落ちなら譲る」が一度も通らなくなります。\n"+
			"  実際のコマンド: %s", "0.1.0", cmd)
	}
	// 版の出どころ。api のイメージと同じ土台でなければ比較が噛み合いません。
	// （`server/Dockerfile` は --build-arg が無いとき server/VERSION へ落ちます）
	if !strings.Contains(cmd, "${VERSION}") {
		t.Errorf("版が変数で渡されていません: %s", cmd)
	}
	b, err := os.ReadFile(workflow)
	if err != nil {
		t.Fatal(err)
	}
	var sets []string
	for _, line := range strings.Split(srcscan.Code(b), "\n") { // 注記を落とす（台帳 P4-22）
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "VERSION=") {
			sets = append(sets, trimmed)
		}
	}
	if len(sets) == 0 {
		t.Fatal("VERSION を決めている行が（コメント以外に）ありません。走査が壊れています")
	}
	if !strings.Contains(strings.Join(sets, "\n"), "server/VERSION") {
		t.Errorf("版の出どころが server/VERSION ではありません（%v）。"+
			"api のイメージ（server/Dockerfile）と同じ土台にしてください", sets)
	}
}

// ★**出荷する経路すべてで、版が実在するシンボルへ渡っていること。**
//
// `-X` は存在しないシンボルへ渡してもエラーになりません。実測 (2026-10-27):
// `var version` だけの package に `-X main.Version=9.9.9` を渡すと build は成功し、
// 実行結果は既定値のまま。**`release.yml` は長らく大文字の `main.Version` に
// 渡していたので、GitHub Release で配った agent / watchdog は版を名乗れず、
// update-check が毎回同じファイルを提示し続ける状態でした。**
//
// agent と watchdog はどちらも `var version`（小文字）です。
func TestEveryShippingPathStampsAnExistingVersionSymbol(t *testing.T) {
	t.Skip("公開版は release.yml を同梱しない")
	root := filepath.Join("..", "..", "..")

	// 宣言されているシンボルを実物から読む（検査が綴りを決め打ちしないため）
	for _, main := range []string{
		filepath.Join(root, "agent", "cmd", "agent", "main.go"),
		filepath.Join(root, "agent", "cmd", "watchdog", "main.go"),
	} {
		code, err := srcscan.ReadCode(main)
		if err != nil {
			t.Fatalf("%s を読めません: %v", main, err)
		}
		if !strings.Contains(code, "var version ") {
			t.Fatalf("%s に `var version` がありません。"+
				"シンボル名が変わったなら、下の検査の綴りも一緒に変えてください", main)
		}
	}

	type target struct{ workflow, out string }
	// ★**イメージが焼かない名前も入れること。** `server/Dockerfile` が作る 13 名に
	// `-prevention` と `-esf` は無いので（実測 2026-10-27）、Seed に上書きされる
	// ことがなく、**ワークフローが commit した実体がそのまま端末へ配られます。**
	// `-ebpf` より直接的で、版の刻み忘れがそのまま端末に届きます。
	//
	// この 2 本は `-ldflags="-s -w"` だけで建てており、**出荷していた実体は版を
	// 名乗れていませんでした**（実測 2026-10-27: commit 済みの
	// `downloads/edr-agent-windows-amd64-prevention.exe` の buildinfo は
	// `-tags=prevention` / `-ldflags=-s -w`）。
	// 2026-12-15 から、配る強制版を焼くのは scripts/release/build-forced.sh
	// （ワークフローは焼けることを確かめるだけ）。**配る方を外さないこと。**
	forced := filepath.Join(root, "scripts", "release", "build-forced.sh")
	targets := []target{
		{forced, ebpfName},
		{forced, "edr-agent-windows-amd64-prevention.exe"},
		{filepath.Join(root, ".github", "workflows", "agent-ebpf.yml"), ebpfName},
		{filepath.Join(root, ".github", "workflows", "agent-windows-prevention.yml"),
			"edr-agent-windows-amd64-prevention.exe"},
		{filepath.Join(root, ".github", "workflows", "agent-macos-esf.yml"),
			"edr-agent-darwin-arm64-esf"},
		{filepath.Join(root, ".github", "workflows", "agent-macos-esf.yml"),
			"edr-agent-darwin-amd64-esf"},
	}
	// release.yml は matrix で名前を組むので、`./cmd/agent/...` を建てる行で見ます。
	b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var cmds []string
	var cur strings.Builder
	// 注記の行は srcscan で落とす（YAML なので `#` の行だけ。`--` の継続行は残る）。
	for _, line := range strings.Split(srcscan.CodeOf("release.yml", b), "\n") {
		trimmed := strings.TrimSpace(line)
		if rest, cont := strings.CutSuffix(trimmed, `\`); cont {
			cur.WriteString(strings.TrimSpace(rest))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(trimmed)
		cmds = append(cmds, cur.String())
		cur.Reset()
	}
	var shipped int
	for _, c := range cmds {
		if !strings.Contains(c, "go build") {
			continue
		}
		if !strings.Contains(c, "./cmd/agent") && !strings.Contains(c, "./cmd/watchdog") {
			continue
		}
		shipped++
		if strings.Contains(c, "-X main.Version=") {
			t.Errorf("release.yml が大文字の `main.Version` に渡しています。"+
				"agent / watchdog のシンボルは `version`（小文字）なので、"+
				"**版は黙って捨てられます**: %s", c)
		}
		if !strings.Contains(c, "-X main.version=") {
			t.Errorf("release.yml が `-X main.version=` を渡していません: %s", c)
		}
	}
	if shipped == 0 {
		t.Fatal("release.yml に agent / watchdog を建てる go build が見つかりません。走査が壊れています")
	}
	for _, tg := range targets {
		cmd := buildCommandFor(t, tg.workflow, tg.out)
		if strings.Contains(cmd, "-X main.Version=") {
			t.Errorf("%s が大文字の `main.Version` に渡しています: %s", tg.workflow, cmd)
		}
		// **渡していないことも落とす。** 大文字だけを見ていると、`-X` が丸ごと
		// 無い状態（この 2 本の実際の姿）を通してしまいます。
		if !strings.Contains(cmd, "-X main.version=") {
			t.Errorf("%s の go build が `-X main.version=` を渡していません（%s）。\n"+
				"  この名前はイメージが焼かないので、ここで commit した実体が**そのまま\n"+
				"  端末へ配られます**。版が無いと端末は 0.1.0 を名乗り続け、update-check が\n"+
				"  毎回同じ実体を提示し、端末は 3 回で attempts_exhausted に至って\n"+
				"  **以後 1 度も更新を受け取りません**。\n"+
				"  実際のコマンド: %s", tg.workflow, tg.out, cmd)
		}
		// 版の出どころを揃える（api のイメージは server/VERSION へ落ちる）。
		if !strings.Contains(cmd, "${VERSION}") {
			t.Errorf("%s が版を変数で渡していません（%s）: %s", tg.workflow, tg.out, cmd)
		}
	}
}

// ─── 守った名前が配布中の一覧に無いとき（指摘 4）────────────────────────

// `agent-ebpf.yml` は downloads/ に commit するだけで**再署名しません**。
// だから「一覧に無いのにディスクには在る」が普通に起きます。その名前を守ると
// Place は in_sync を返して置き場まで消すので、**その variant の端末は更新を
// 受け取れないまま、どの指標も異常を出しません**（マニフェスト検査は「載っている
// のに無い」しか見ない）。少なくとも名指しで警告すること。
func TestPreservedButUnlistedIsNotSilent(t *testing.T) {
	dstDir, srcDir := t.TempDir(), t.TempDir()

	// 強制版を含めずに署名してから置く（= 一覧に載っていない状態）
	write(t, filepath.Join(dstDir, "edr-agent-linux-arm64"), "arm64")
	signDir(t, dstDir, "1.4.23")
	cpBin(t, buildTiny(t, "ebpf,prevention", "1.4.26"), filepath.Join(dstDir, ebpfName))
	cpBin(t, buildTiny(t, "ebpf", "1.4.26"), filepath.Join(srcDir, ebpfName))

	raw, err := os.ReadFile(filepath.Join(dstDir, updater.ReleaseManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var m updater.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, a := range m.Artifacts {
		if a.Filename == ebpfName {
			t.Fatalf("前提が崩れています: %s が一覧に載っています", ebpfName)
		}
	}

	logs := captureLogs(t)
	p, err := Place(srcDir, dstDir, "1.4.26")
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != PlaceInSync {
		t.Fatalf("前提: in_sync になるはず（なった: %s）", p.Mode)
	}
	got := logs.String()
	if !strings.Contains(got, ebpfName) || !strings.Contains(got, "一覧に載っていません") {
		t.Errorf("守った名前が一覧に無いことを警告していません。\n出た記録:\n%s", got)
	}
}
