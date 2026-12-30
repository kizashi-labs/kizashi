package envcheck

// 毎時の検査（deploy/drift-check）が、検証サーバ自身の EDR のルールに当たる
// コマンドを起動しないこと。
//
// 背景（2026-12-15、検証 EC2 の open のアラート 7,884 件のうち）:
//
//	Container and Orchestration Discovery      571 件  bind-mount-drift.sh の `docker ps`
//	Security Tooling Enumeration (Linux)       623 件  audit-textfile.sh の `auditctl -s` / `-l`
//
// どちらも見張りが毎時自分で鳴らしていた。updater の SnapshotContainerHealth
// （#1894 の後、`docker ps` を Engine API に替えた）と同じく、**ルールは緩めずに**
// 道具の側を Docker Engine API／audit の netlink を直に読む形にした。
// 攻撃者の `docker ps` や `auditctl -l` を見たいのは変わらないからである。
//
// ★**`curl --unix-socket …/docker.sock` に替えてはいけない。** ソケットのパスが
// コマンドラインに載り、コンテナ脱出のルール（`CommandLine|contains: docker.sock`、
// level high）に当たる。道具は python3 の標準ライブラリで読み、パスは標準入力の中に置く。
//
// ここは `scripts/tests/drift-self-noise.sh` を走らせる薄い包み。docker は偽の
// コマンド、Engine API は使い捨ての unix ソケットに立てた偽のサーバ、netlink は
// 返事のバイト列を直に渡すので、本物の docker にも検証 EC2 にも触らない。
// 旧実装（`docker ps` と auditctl を起動する版）を入れると 19 件中 14 件落ちることを
// 確かめてある。

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDriftCheckDoesNotTripOwnDetection(t *testing.T) {
	if runtime.GOOS != "linux" {
		// unix ソケットの偽サーバと AF_NETLINK を使うので Linux でしか測れない。
		// **「走らなかった」を「通った」と読まないこと。**
		t.Skipf("%s では走りません（unix ソケットと netlink が要る）。CI の Server Tests (Go) で走ります", runtime.GOOS)
	}
	root := repoRootForDSNScan(t)
	script := filepath.Join(root, "scripts", "tests", "drift-self-noise.sh")

	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("bash がありません（%v）。この検査は走っていません", err)
	}
	for _, tool := range []string{"python3", "mktemp", "sha256sum", "stat", "sed", "grep", "awk"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s がありません（%v）。この検査は走っていません", tool, err)
		}
	}

	out, err := exec.Command(bash, script).CombinedOutput()
	text := string(out)
	if err != nil {
		t.Errorf("毎時の検査が自分の EDR を鳴らさないことの検査が落ちました（%v）。\n"+
			"**bind-mount-drift.sh が `docker ps` を起動していないか**／"+
			"**一覧が Engine API から docker ps と同じ名前・並びで読めているか**／"+
			"**audit-textfile.sh が auditctl を起動していないか**／"+
			"**netlink の返事（enabled・key）の読み方**のどれかが壊れています。\n%s", err, text)
		return
	}
	// 0 件でも緑に見える形を塞ぐ（走っていないのに通ったと読まない）。
	if !strings.Contains(text, "19 件すべて意図どおりです") {
		t.Errorf("検査が 19 件を走り切っていません。**0 件は緑ではありません**:\n%s", text)
	}
}
