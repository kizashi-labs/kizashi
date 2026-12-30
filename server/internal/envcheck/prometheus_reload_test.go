package envcheck

// Prometheus の読み直し（scripts/prometheus-reload.sh）は、**直らない場合に打たず、
// どの出口でも指標を書く**こと。
//
// 背景（2026-12-09 に測った）: `scripts/config-drift.sh` は 2026-11-12 からこのずれを
// **報告している**。報告だけで何も直さないので、**読み直させる人が居なかった**。
// 12-03〜12-09 の `[config]` の NG を数えると:
//
//	74 件  設定ファイルが、Prometheus が最後に読み込んだ後に変わっています
//	 7 件  作業ツリーが main から遅れています
//	 5 件  同様（遅れの数が違うだけ）
//
// ★**実害。** #2347 が足した警報 `EDRImagePruneUntracked` は 12-09 01:06Z に main へ
// 入り、ファイルは正しく置かれ promtool も通っていたが、Prometheus は 12-05
// 02:06:58Z に読んだ一式を持ったままだった。手で読み直させるまで **14 時間、その
// 警報は `/api/v1/rules` に存在しなかった**。
//
// ★**「鳴っていなかった」ではなく「常時鳴っていた」が本当の形。**
// `EDRDeployedStateDrift`（`kizashi_drift_ok == 0`, for 6h）は 12-03 00:00Z から
// firing し続け、メール通知も出ていた（累計 261 件・失敗 0）。ラベルは `check` だけ
// なので、**同じ check の中で別の問題に入れ替わっても区別できない** —— 12-08 12:51Z
// から別の未読込で既に NG で、#2347 が入った 01:07Z には**文面の時刻だけが差し替わり、
// ok も problems も警報も動かなかった**。だから「新しく壊れた」は測れなかった。
// イメージの片付けと同じ形（道具はあったが起こす人が居なかった）なので、同じように
// タイマーで起こす。
//
// ★**「ずれている → とにかく reload」にしてはいけない。** ここが本体である。
//
//  1. **中身がホストと違う**場合（ファイル単体の bind mount が古い inode を掴んで
//     いる。2026-11-12 実測）、`/-/reload` は**同じ古い中身を読み直すだけ**で直らない。
//     打てば「直した」と記録が残り、**直っていないのに誰も見に来なくなる**
//     → 打たずに `restart_required` を立て、再起動の手順を出す
//  2. **直近の読み込みが失敗している**場合、もう一度打っても同じところで落ちる。
//     毎時打ち続けて journal を埋めるだけになる → 打たずに `failed`
//  3. **打ったのに据わらなかった**場合に `done` を立てると、**失敗が成功として
//     記録される** → `failed` を立て、`edr-change` の記録も書かない
//
// ★**どの出口でも指標を書くこと。** 書かない出口が 1 つあると、そこを通ったときだけ
// 系列が古いままになり、`EDRPrometheusReloadMetricsMissing` が本当に止まったときと
// 区別できない。とくに**見送り（印があった）の出口**（`skipped`）は、イメージの
// 片付け側で同じ穴を塞いである。
//
// ★**この道具は印を取らない（見るだけ）。** CLAUDE.md「変更するなら claim で止める」
// は**セッションの作業**の作法で、1 時間ごとのタイマーが印を取ると、その間ずっと人が
// 取れなくなる。`ec2-image-prune.sh` が同じ理由で「印が在れば見送る」にしている。
//
// ここは `scripts/tests/prometheus-reload.sh` を走らせる薄い包み。偽の docker と
// edr-change を PATH に置くので、**本物の docker にも検証 EC2 にも触らない**。

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrometheusReloadDoesNotPostWhenItCannotHelp(t *testing.T) {
	root := repoRootForDSNScan(t)
	script := filepath.Join(root, "scripts", "tests", "prometheus-reload.sh")

	bash, err := exec.LookPath("bash")
	if err != nil {
		// **「bash が無い」を「意図どおり」と読まないこと。**
		t.Skipf("bash がありません（%v）。この検査は走っていません —— CI の "+
			"Server Tests (Go) では走ります", err)
	}
	for _, tool := range []string{"mktemp", "sha256sum", "date", "find"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s がありません（%v）。この検査は走っていません", tool, err)
		}
	}

	out, err := exec.Command(bash, script).CombinedOutput()
	text := string(out)
	if err != nil {
		t.Errorf("Prometheus の読み直しの検査が落ちました（%v）。\n"+
			"**check では打たない**／**apply に名乗りが要る**／**印があれば見送り、"+
			"それでも skipped=1 を書く**／**揃っていれば打たない**／"+
			"**中身がホストと違えば打たず restart_required を立てる**／"+
			"**直近の読み込みが失敗していれば打たない**／**据わらなければ failed を"+
			"立て、done も記録も書かない**／**どの出口でも指標を書く**のどれかが"+
			"壊れています。\n%s", err, text)
		return
	}
	// 0 件でも緑に見える形を塞ぐ（走っていないのに通ったと読まない）。
	if !strings.Contains(text, "44 件すべて意図どおりです") {
		t.Errorf("検査が 44 件を走り切っていません。**0 件は緑ではありません**:\n%s", text)
	}
}
