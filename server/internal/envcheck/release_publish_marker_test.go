package envcheck

// 配布の本体（scripts/release/publish-remote.sh）は、終わるときに**自分の印だけ**を
// 外すこと。
//
// **実測 (2026-11-20)**: release.sh publish は手元で印を取り、手元で外していた。
// 失敗の経路は外していたが、**手元のプロセスそのものが殺されると**（見張りの親を
// 止めた・端末を閉じた）印が期限の 2 時間まで残り、来た人は理由の無い待ちをする。
// 同じ日に別のセッションの publish でこれが起き、印が 7 分残った。
//
// ★**手元で trap して外すのは誤り。** SSM で送った本体は、手元が死んでも箱の上で
// 走り続ける。手元で外すと、差し替えの最中に印だけが消える。外してよいのは、
// 本体が終わったことを知っている者＝本体だけなので、本体の EXIT で外す。
//
// ここは `scripts/tests/release-publish-marker.sh` を走らせる薄い包み。使い捨ての
// HOME を建てるので、本物の検証 EC2 にも手元のリポジトリにも触らない。

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleasePublishReleasesOnlyItsOwnMarkerOnExit(t *testing.T) {
	root := repoRootForDSNScan(t)
	script := filepath.Join(root, "scripts", "tests", "release-publish-marker.sh")

	bash, err := exec.LookPath("bash")
	if err != nil {
		// **「bash が無い」を「意図どおり」と読まないこと。**
		t.Skipf("bash がありません（%v）。この検査は走っていません —— CI の "+
			"Server Tests (Go) では走ります", err)
	}
	for _, tool := range []string{"git", "base64", "mktemp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s がありません（%v）。この検査は走っていません", tool, err)
		}
	}

	out, err := exec.Command(bash, script).CombinedOutput()
	text := string(out)
	if err != nil {
		t.Errorf("配布の本体が印を外す検査が落ちました（%v）。\n"+
			"**途中で抜けたときに自分の印を外す**か**他人の印は外さない**が"+
			"壊れています。\n%s", err, text)
		return
	}
	// 0 件でも緑に見える形を塞ぐ（走っていないのに通ったと読まない）。
	if !strings.Contains(text, "9 件すべて意図どおりです") {
		t.Errorf("検査が 9 件を走り切っていません。**0 件は緑ではありません**:\n%s", text)
	}
}
