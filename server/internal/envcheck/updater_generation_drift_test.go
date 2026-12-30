package envcheck

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**ラベルが在ることと、世代が揃っていることは別である。**
//
// #1986 が updater のイメージに `org.opencontainers.image.revision` を入れた
// （`store.TestUpdaterImageCarriesRevision` が Dockerfile と compose を見ている）。
// しかし**それを突き合わせる所が無かった**。
//
//	実測 (2026-11-18、検証 EC2):
//	  kizashi-updater     image=local-185e2bcc
//	  kizashi-api 他 3 つ  image=local-baed88f5
//	→ 世代が違っていたが、scripts/service-build-drift.sh は OK を出していた。
//	  対象が api/ingestion/detection の 3 つだけだったから。
//
// 2026-10-26 の実測（api だけ焼き直して ingestion が 4 日・detection が 11 日
// 遅れていた）と同じ形が、updater について残っていた。updater は**他の全
// サービスを入れ替える側**なので、遅れていると「どの更新論理が効いているか」
// が分からなくなる。
//
// この検査は 3 つを固定する。どれが欠けても、updater は黙って遅れられる。
func TestTheUpdaterGenerationIsCompared(t *testing.T) {
	t.Skip("公開版は updater を同梱しない")
	root := repoRoot(t)

	// 1. 世代の突き合わせが updater を見ること。
	sh, err := srcscan.ReadCode(filepath.Join(root, "scripts", "service-build-drift.sh"))
	if err != nil {
		t.Fatalf("service-build-drift.sh: %v", err)
	}
	if !strings.Contains(sh, "kizashi-updater") {
		t.Error("scripts/service-build-drift.sh が kizashi-updater を見ていない。" +
			"ラベルが入っても、突き合わせる所が無ければ updater は黙って遅れる")
	}
	// ★**居ないときに黙らないこと。** updater は自動更新を入れた構成にしか
	// 居ない（deploy/docker-compose.prod.yml には無い）。居ないから照合から
	// 外すのは正しいが、無言で外すと「見ていない対象が無言で消える」——
	// この道具が塞いでいる穴そのものになる。
	if !strings.Contains(sh, "配備されていません") {
		t.Error("scripts/service-build-drift.sh が、updater が居ないときにそう言っていない。" +
			"黙って飛ばすと、照合から外れたことが読む人に分からない")
	}

	// 2. 手で焼く手順に updater が入っていること。
	//    compose が GIT_COMMIT を渡せても、焼く対象を並べるのは人である。
	//    `build api ingestion detection` だけを打つと、updater は古い世代で残る。
	md, err := srcscan.ReadCode(filepath.Join(root, "CLAUDE.md"))
	if err != nil {
		t.Fatalf("CLAUDE.md: %v", err)
	}
	if !strings.Contains(md, "docker compose build api ingestion detection updater") {
		t.Error("CLAUDE.md の手で焼く手順に updater が無い。" +
			"3 サービスだけ焼く手順のままだと、updater は入れ替わらずに遅れていく")
	}

	// 3. 動いている実体からも世代が読めること。
	//
	// ★ラベルは `docker inspect`、つまり**イメージ**の属性である。updater が
	// 他の全サービスを入れ替える側であることを考えると、`docker logs` からも
	// 読めるほうがよい（イメージを剥がさずに、動いている物を測れる）。
	df, err := srcscan.ReadCode(filepath.Join(root, "deploy", "docker", "updater.Dockerfile"))
	if err != nil {
		t.Fatalf("updater.Dockerfile: %v", err)
	}
	// ビルド用ステージ（最後の FROM より前）で焼くこと。
	last := strings.LastIndex(df, "\nFROM ")
	if last < 0 {
		t.Fatal("updater.Dockerfile に FROM が無い（この検査の前提が崩れた）")
	}
	builder := df[:last]
	for _, want := range []string{"ARG GIT_COMMIT", "-X main.Commit=${GIT_COMMIT}"} {
		if !strings.Contains(builder, want) {
			t.Errorf("updater.Dockerfile のビルド用ステージに %q が無い。"+
				"実行ファイルに世代が入らないので、動いている updater を測るには"+
				"イメージを剥がすしかない", want)
		}
	}

	// 受け皿が在ること。★`-X` は**存在しないシンボルをリンカが黙って捨てる**
	// （deploy/docker/server.Dockerfile が `-X main.version`（小文字）を焼いて
	// いて、server の main には大文字の Version しか無かった実例がある）。
	mg, err := srcscan.ReadCode(filepath.Join(root, "server", "cmd", "updater", "main.go"))
	if err != nil {
		t.Fatalf("cmd/updater/main.go: %v", err)
	}
	if !regexp.MustCompile(`var\s+Commit\s*=`).MatchString(mg) {
		t.Error("cmd/updater/main.go に `var Commit` が無い。" +
			"`-X main.Commit=...` は存在しないシンボルなら黙って捨てられるので、" +
			"焼いたつもりで何も入らない")
	}
	if !strings.Contains(mg, `"commit", Commit`) {
		t.Error("cmd/updater/main.go が起動ログに commit を出していない。" +
			"それが無いと、動いている実体を測るのにイメージを剥がす必要がある")
	}
}
