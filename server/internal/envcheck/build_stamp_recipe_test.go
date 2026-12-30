package envcheck

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**世代をラベルで読める状態は、焼く側が `GIT_COMMIT` を渡すことに乗っている。**
//
// `server/Dockerfile` は `ARG GIT_COMMIT=unknown` を受けて
// `LABEL org.opencontainers.image.revision=$GIT_COMMIT` を出す
// （`store/dockerfile_build_stamp_test.go` がそこを固定している）。compose は
// その引数に `${GIT_COMMIT:-unknown}` を渡す。**環境変数が無ければ `unknown`。**
//
// `deploy.sh` と CI の `docker.yml` は渡している。抜けていたのは**手打ちの
// `docker compose build`** で、CLAUDE.md の手順にも書かれていなかった。
//
//	実測 (2026-11-17、検証 EC2): 3 サービスとも revision=unknown だった。
//	`service-build-drift.sh` は「タグから推定」のまま OK を出していて、
//	**同じタグの別の中身でも揃って見える**状態だった（タグは付け替えられる）。
//	GIT_COMMIT を渡して焼き直したら「ラベルで確認」に変わった。
//
// この検査は 3 つを固定する。どれが欠けても、世代の確認がタグ頼みに戻る。
func TestTheBuildStampRecipeIsReachable(t *testing.T) {
	t.Skip("公開版は deploy.sh を同梱しない")
	root := repoRoot(t)

	// 1. サーバの 3 サービスを焼く compose は、GIT_COMMIT を build args に渡すこと。
	//    （渡していない compose で焼くと、ラベルが入る道が無い）
	// ★ 2 つの compose は**別の Dockerfile** を焼く（どちらもラベルを出す。
	// `store/dockerfile_build_stamp_test.go` が両方を見ている）。
	composeFiles := []struct{ rel, dockerfile string }{
		{"docker-compose.yml", "server/Dockerfile"},
		{filepath.Join("deploy", "docker-compose.prod.yml"), "deploy/docker/server.Dockerfile"},
	}
	for _, c := range composeFiles {
		rel := c.rel
		code, err := srcscan.ReadCode(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		buildsServer := regexp.MustCompile(`dockerfile:\s*` + regexp.QuoteMeta(c.dockerfile))
		if !buildsServer.MatchString(code) {
			t.Errorf("%s が %s を焼かなくなっている。"+
				"この検査の前提が崩れたので、対象の一覧を直すこと", rel, c.dockerfile)
			continue
		}
		if !strings.Contains(code, "GIT_COMMIT: ${GIT_COMMIT:-unknown}") {
			t.Errorf("%s が build args に GIT_COMMIT を渡していない。"+
				"イメージのラベル org.opencontainers.image.revision が入らないので、"+
				"世代の確認がタグ頼みになる（タグは付け替えられる）", rel)
		}
	}

	// 2. 自動の経路は渡していること。手で渡すのを忘れても、ここは効く。
	for _, c := range []struct{ rel, want string }{
		{"deploy.sh", "export GIT_COMMIT="},
		{filepath.Join(".github", "workflows", "docker.yml"), "GIT_COMMIT="},
	} {
		code, err := srcscan.ReadCode(filepath.Join(root, c.rel))
		if err != nil {
			t.Fatalf("%s: %v", c.rel, err)
		}
		if !strings.Contains(code, c.want) {
			t.Errorf("%s が GIT_COMMIT を渡さなくなっている（%q が無い）。"+
				"自動の経路で渡さないなら、焼いたイメージの世代が読めなくなる", c.rel, c.want)
		}
	}

	// 3. ★**手打ちの手順にも書いてあること。** compose が引数を渡せても、
	//    環境変数を立てるのは人である。手順に書いていないと忘れられる
	//    （実測ではまさに忘れられていた）。
	md, err := srcscan.ReadCode(filepath.Join(root, "CLAUDE.md"))
	if err != nil {
		t.Fatalf("CLAUDE.md: %v", err)
	}
	for _, want := range []string{
		"export GIT_COMMIT=$(git rev-parse HEAD)",
		"docker compose build api ingestion detection",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("CLAUDE.md の手で焼く手順に %q が無い。"+
				"手打ちで GIT_COMMIT を渡さないと revision=unknown になり、"+
				"service-build-drift.sh がタグからの推定に落ちる", want)
		}
	}

	// 4. 推定に落ちたことが読む人に分かること（道具側）。
	sh, err := srcscan.ReadCode(filepath.Join(root, "scripts", "service-build-drift.sh"))
	if err != nil {
		t.Fatalf("service-build-drift.sh: %v", err)
	}
	if !strings.Contains(sh, "タグからの推定です") {
		t.Error("service-build-drift.sh が、タグから推定したことを OK の行で言っていない。" +
			"「ラベルで確かめた」と「タグが同じだった」の区別が付かないと、" +
			"同じタグの別の中身が揃って見える")
	}
	if !strings.Contains(sh, "（ラベルで確認）") {
		t.Error("service-build-drift.sh が、ラベルで確かめた場合にそう言っていない")
	}
}

// ★**誤用が測定の形で黙らないこと。**
//
// `scripts/ec2-change-log.sh` は手元（運用者の PC）から実行する道具で、中身だけを
// SSM で送る。**検証 EC2 の上で動かすと半分だけ動く** —— 送り手
// （`deploy/scripts/ssm-run.sh`）が箱に無く、`aws` も入っていないので、記録の
// 読み出しが落ちたまま「（0 件。CloudTrail は数分遅れて出る）」だけが出る。
//
//	実測 (2026-11-17): `verify-ec2.sh --script scripts/ec2-change-log.sh read` と
//	して箱の上で動かし、**0 件という測定結果に見えた**。この道具の目的は
//	「記録が 0 行でも『変わっていない』とは読まない」ことなので、自分が測れて
//	いないときに測定の形で黙るのは、いちばんしてはいけない失敗である。
func TestTheChangeLogToolRefusesWhenItCannotMeasure(t *testing.T) {
	root := repoRoot(t)
	s, err := srcscan.ReadCode(filepath.Join(root, "scripts", "ec2-change-log.sh"))
	if err != nil {
		t.Fatalf("ec2-change-log.sh: %v", err)
	}

	// 門そのもの。
	if !strings.Contains(s, "need_local_tools") {
		t.Fatal("ec2-change-log.sh に、手元の道具が揃っているかの門（need_local_tools）が無い")
	}
	// read は CloudTrail も見るので aws も要る。
	if !strings.Contains(s, "need_local_tools --with-aws") {
		t.Error("read の経路で aws の有無を見ていない（CloudTrail と SG が照会できない）")
	}
	// ★**断るときに何も報告しないこと。** 半分の出力は 0 件に見える。
	if !strings.Contains(s, "0 件と読まれないように") {
		t.Error("測れないときに「何も報告しない」と言っていない。" +
			"半分だけ出すと測定結果に見える")
	}
	if !strings.Contains(s, "検証 EC2 の上で動かしていませんか") {
		t.Error("誤用（箱の上で動かした）の可能性を指していない。" +
			"実測ではこれがそのまま踏まれた")
	}
}
