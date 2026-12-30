package envcheck

// ずれの警報は、**同じ `check` の中で問題が入れ替わったら新しく鳴る**こと。
//
// 背景（2026-12-09〜10 に測った）: `EDRDeployedStateDrift` のラベルは
// `kizashi_drift_ok{check}` の `check` だけである。Alertmanager は**ラベルの組を
// 1 つの警報として数える**ので、`check="config"` が NG である限り、**中の問題が
// 別のものに入れ替わっても同じ警報が続いているだけ**に見える。
//
//	12-03 00:00Z〜  EDRDeployedStateDrift{check="config"} が firing（通知 261 件・失敗 0）
//	12-08 12:51Z    別の未読込で既に NG
//	12-09 01:07Z    #2347 の警報が読み込まれていないという**新しい**問題が入った
//	                → 文面の時刻だけが差し替わり、ok も problems も警報も動かなかった
//
// ★**「鳴っていなかった」のではない。鳴り続けていたので、新しい問題が埋もれた。**
// `kizashi_drift_problems`（件数）も動かない —— 1 件が別の 1 件に替わっただけだから。
//
// そこで `drift-textfile.sh` は NG 行ごとに
// `kizashi_drift_problem{check,id} 1` を書く。`id` は NG の文面から
// **時刻・SHA・数値を落として**取った sha256 の先頭 8 桁なので:
//
//	同じ問題が続いている       文面の時刻だけが変わる → **id は変わらない**（for: 6h が効く）
//	問題が入れ替わった         別の id の系列になる   → **別の警報として通知される**
//
// ★**集計側の `EDRDeployedStateDrift` は残す。** 検証 EC2 に古い
// `drift-textfile.sh` が居るあいだ `kizashi_drift_problem` は 1 本も出ないので、
// 新しい警報だけにすると**黙って何も鳴らなくなる**。
//
// ★**`id` を「道具の名前」や「NG の件数」から作ってはいけない。** どちらも問題が
// 入れ替わっても変わらないので、この警報が答えようとしている問いに答えられない。
// `scripts/tests/drift-problem-id.sh` の 4・5 件目がそれを測る（`$check` を
// ハッシュする実装に替えると 2 件落ちることを確かめてある）。
//
// ★**journal の行を切り詰めないこと。** `cut -c` は（GNU でも）**バイト単位**で
// 切るので、日本語の NG 文は多バイト文字の途中で割れる。journald はその行を
// `[107B blob data]` と出すので、**文面を引くための行だけが黙って読めなくなる**
// （id は textfile に出ているので、壊れて見えない）。実測 (2026-12-10): #2393 を
// 検証 EC2 へ入れた直後、`journalctl -u edr-drift-check` に出ていたのは
// `bash[1727708]: [107B blob data]` だけで、ランブックが「文面は journal に出て
// います」と案内した先が空だった。**手元の検査は通っていた** —— 道具自身の出力も
// 同じ stdout に入るので、全体を grep すると自分の切れた行ではなく道具の行に当たる。
//
// ここは `scripts/tests/drift-problem-id.sh` を走らせる薄い包み。使い捨ての
// `scripts/` に偽の検査道具を置くので、**本物の検証 EC2 には触らない**。

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDriftProblemHasPerProblemIdentity(t *testing.T) {
	root := repoRootForDSNScan(t)
	script := filepath.Join(root, "scripts", "tests", "drift-problem-id.sh")

	bash, err := exec.LookPath("bash")
	if err != nil {
		// **「bash が無い」を「意図どおり」と読まないこと。**
		t.Skipf("bash がありません（%v）。この検査は走っていません —— CI の "+
			"Server Tests (Go) では走ります", err)
	}
	for _, tool := range []string{"mktemp", "sha256sum", "sed", "grep", "iconv"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s がありません（%v）。この検査は走っていません", tool, err)
		}
	}

	out, err := exec.Command(bash, script).CombinedOutput()
	text := string(out)
	if err != nil {
		t.Errorf("問題ごとの見分けの検査が落ちました（%v）。\n"+
			"**NG が無ければ系列を書かない**／**NG 1 行につき 1 系列**／"+
			"**時刻だけが変わっても id は同じ**／**SHA や数値だけが変わっても id は同じ**／"+
			"**別の問題なら別の id（件数は 1 のまま）**／**同じ文面は 1 系列にまとめる**／"+
			"**check ごとに分かれる**／**道具が落ちても 1 件として出す**／"+
			"**journal の行が正しい UTF-8 で、文面を切り詰めない**の"+
			"どれかが壊れています。\n%s", err, text)
		return
	}
	// 0 件でも緑に見える形を塞ぐ（走っていないのに通ったと読まない）。
	if !strings.Contains(text, "16 件すべて意図どおりです") {
		t.Errorf("検査が 16 件を走り切っていません。**0 件は緑ではありません**:\n%s", text)
	}
}
