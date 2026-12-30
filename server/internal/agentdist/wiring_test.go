package agentdist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// Dockerfile の焼き込み先と、コードが読む場所が一致すること。
//
// **片方だけ変えても、どちらのファイルも単体では正しく見えます。**
// ずれた場合の症状は「配布物が出ない」ではなく「起動はするが古い配布物のまま」
// で、外形上は何も異常に見えません。
func TestDockerfileBakesWhereSeedReads(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "Dockerfile"))
	if err != nil {
		t.Fatalf("server/Dockerfile を読めません: %v", err)
	}
	src := srcscan.Code(b)

	if !strings.Contains(src, "COPY --from=agent-builder /downloads "+BakedDir) {
		t.Errorf("Dockerfile が %s へ焼いていません。\n"+
			"  Seed はここから読みます。ずれると**起動はするのに古い配布物のまま**になります", BakedDir)
	}
	// マウントで隠れる場所へ焼き戻していないこと。
	if strings.Contains(src, "COPY --from=agent-builder /downloads /downloads") {
		t.Error("Dockerfile が /downloads へ直接焼いています。" +
			"**そこは bind-mount で隠れるので、配布物が出ません**")
	}
}

// compose が配布ディレクトリを永続パスへ bind-mount していること。
//
// **これが無いと署名運用が成立しません。** release.json.sig はオフラインの鍵で
// 付けるので配布ディレクトリにしか存在せず、そこがイメージの中だと再ビルドで
// 消えます —— 署名しても次のデプロイで自動更新が 404 に戻ります。
func TestComposeMountsThePersistentDownloadDir(t *testing.T) {
	t.Skip("公開版は自動更新（署名済みマニフェストの配布）を同梱しない。配布物は起動のたびにイメージから展開する")
	// ★**注記を落としてから見る。** 以前は `string(b)` を見ていたので、
	// **本物のマウント行を消して注記に文字列だけ残すと緑のまま**だった
	// （2026-11-06 に変異で実証）。ここが守っているのは「消えると署名しても
	// 次のデプロイで 404 に戻る」ことなので、注記で満たされては意味が無い。
	src, err := srcscan.ReadCode(filepath.Join("..", "..", "..", "docker-compose.yml"))
	if err != nil {
		t.Skipf("docker-compose.yml を読めません: %v", err)
	}
	if !strings.Contains(src, ":/downloads") {
		t.Error("docker-compose.yml が /downloads を bind-mount していません。\n" +
			"  **署名済みマニフェストが再ビルドのたびに消えます**\n" +
			"  （署名しても次のデプロイで自動更新が 404 に戻る、回しようのない運用になります）")
	}
}
