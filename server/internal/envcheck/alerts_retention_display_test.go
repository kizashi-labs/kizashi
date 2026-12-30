package envcheck

// alerts の保持は**同じ日数を 2 か所が持っている**。離れると画面が嘘をつく。
//
//	data_retention_policies.retention_days   画面の「消える見込み」と、手動 purge の境界
//	                                         （handlers.loadPolicyCutoff が読む）
//	ALERT_RETAIN_DAYS（既定 180）             実際に消している掃除役
//	                                         （scheduler.DataRetentionCleaner）
//
// **掃除役は表を読まない。** だから表の値は、自動の挙動については何も言って
// いないのに、画面は「もう消える頃です」と出す。
//
// 実測 (2026-12-02、検証 EC2): 表は 259 が入れた 90 のままで、
//
//	180 日より古くて「終わっている」もの        0 件
//	 90 日より古くて「終わっている」もの   682,223 件
//
// 画面は **68 万行がもう消える頃だと言い続け、押せば本当に消えるボタンが
// その隣にあった**（`loadPolicyCutoff` は PurgePreview と Purge の両方が使う）。
// 消えるのは検知率測定の証跡で、ATT&CK 検知率の再測定はやり直せない。
// 移行 573 で表を 180 に合わせた。
//
// ★**同じ形の食い違いは他にもある**（この検査では見ていない。利用者の判断待ち）:
//
//	events        表 30 日   実際は events_raw の Timescale 保持 90 日
//	audit_logs    表 180 日  AUDIT_RETAIN_DAYS は既定 0 ＝ 明示しない限り消さない
//
// ここで固定するのは alerts の 1 件だけ。**「揃えた」と書いた日数が、
// 片方だけ動かされて離れないこと**を見る。
//
// ★ 走査は `srcscan.ReadCode` を通す（注記に同じ数字が出てくるので、
// 素の全文検索だと**この注記自身で満たされる**。CLAUDE.md の走査ゲートの注意）。

import (
	"path/filepath"
	"regexp"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

func TestAlertsRetentionDisplayMatchesTheCleaner(t *testing.T) {
	root := repoRootForDSNScan(t)

	// 1. 掃除役の既定日数（cmd/api が組み立てる側）。
	mainCode, err := srcscan.ReadCode(filepath.Join(root, "server", "cmd", "api", "main.go"))
	if err != nil {
		t.Fatalf("cmd/api/main.go を読めません: %v", err)
	}
	reEnv := regexp.MustCompile(`getEnvInt\("ALERT_RETAIN_DAYS",\s*(\d+)\)`)
	mEnv := reEnv.FindStringSubmatch(mainCode)
	if mEnv == nil {
		t.Fatalf("cmd/api/main.go に ALERT_RETAIN_DAYS の既定値が見つかりません。" +
			"組み立て方を変えたなら、この検査も一緒に直してください —— " +
			"**見つからないことを「揃っている」と読ませない**ために Fatal にしています")
	}
	cleaner := mEnv[1]

	// 2. 画面と手動 purge が読む側（移行 573 が合わせた値）。
	migCode, err := srcscan.ReadCode(filepath.Join(root, "server", "migrations",
		"573_align_alerts_retention_with_cleaner.sql"))
	if err != nil {
		t.Fatalf("移行 573 を読めません（消したなら、表の値をどう揃えるかを"+
			"別の移行で示してからこの検査を書き換えてください）: %v", err)
	}
	reMig := regexp.MustCompile(`SET retention_days\s*=\s*(\d+)`)
	mMig := reMig.FindStringSubmatch(migCode)
	if mMig == nil {
		t.Fatalf("移行 573 に retention_days の代入が見つかりません")
	}
	display := mMig[1]

	if display != cleaner {
		t.Errorf("alerts の保持日数が 2 か所で食い違っています。"+
			"**画面と手動 purge は %s 日、実際に消すのは %s 日。**\n"+
			"片方だけ動かすと、画面が「もう消える頃です」と嘘をつき、"+
			"その隣に本当に消すボタンが並びます（2026-12-02 に 90 対 180 で"+
			"68 万行がその状態でした）。\n"+
			"  移行 573            SET retention_days = %s\n"+
			"  cmd/api/main.go     getEnvInt(\"ALERT_RETAIN_DAYS\", %s)",
			display, cleaner, display, cleaner)
	}
}
