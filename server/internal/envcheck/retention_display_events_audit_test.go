package envcheck

// `data_retention_policies.retention_days` は**画面の「消える見込み」と手動
// purge の境界**を兼ねる（`loadPolicyCutoff` を `PurgePreview` と `Purge` の
// 両方が読む）。だから実際に消しているものと数字が離れると、**嘘の境界で
// 「押せば本当に消えるボタン」が並ぶ。**
//
// alerts は 573 と `TestAlertsRetentionDisplayMatchesTheCleaner` で閉じた。
// ここは残り 2 件（574）。
//
//	events       表 30 日  → 90（Timescale の保持。002 が events に付けた）
//	audit_logs   表 180 日 → 無期限（AUDIT_RETAIN_DAYS 既定 0 ＝ 何も消さない）
//
// ★ 走査は `srcscan.ReadCode` を通す。注記にも同じ数字が出てくるので、素の
// 全文検索だと**この注記自身で満たされる**（CLAUDE.md の走査ゲートの注意）。

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// events の表示日数は、Timescale が実際に落としている日数と同じでなければ
// ならない。
//
// 実体は 469 で `events_raw` へ移り、`events` は
// `SELECT * FROM events_raw WHERE <テナント条件>` の単純な更新可能ビューに
// なった。**ビュー越しの DELETE は実体まで届く**ので、表示が短いと手動
// purge は Timescale がまだ残すつもりのものを消す。実測 (2026-12-02、
// 検証 EC2): `events_raw` は 2026-09-03〜12-02 ＝ちょうど 90 日分。
func TestEventsRetentionDisplayMatchesTimescale(t *testing.T) {
	root := repoRootForDSNScan(t)

	tsCode, err := srcscan.ReadCode(filepath.Join(root, "server", "migrations",
		"002_timescale_events.sql"))
	if err != nil {
		t.Fatalf("002_timescale_events.sql を読めません: %v", err)
	}
	reTS := regexp.MustCompile(`add_retention_policy\('events',\s*INTERVAL\s*'(\d+) days'\)`)
	mTS := reTS.FindStringSubmatch(tsCode)
	if mTS == nil {
		t.Fatalf("002 に events の保持ポリシーが見つかりません。保持を別の移行へ" +
			"動かしたなら、この検査もその移行を読むように直してください —— " +
			"**見つからないことを「揃っている」と読ませない**ために Fatal にしています")
	}
	timescale := mTS[1]

	migCode, err := srcscan.ReadCode(filepath.Join(root, "server", "migrations",
		"574_align_events_audit_retention_with_reality.sql"))
	if err != nil {
		t.Fatalf("移行 574 を読めません: %v", err)
	}
	reMig := regexp.MustCompile(`SET retention_days = (\d+), updated_at = NOW\(\)\nWHERE type = 'events'`)
	mMig := reMig.FindStringSubmatch(migCode)
	if mMig == nil {
		t.Fatalf("移行 574 に events の retention_days の代入が見つかりません")
	}
	display := mMig[1]

	if display != timescale {
		t.Errorf("events の保持日数が 2 か所で食い違っています。"+
			"**画面と手動 purge は %s 日、Timescale が実際に落とすのは %s 日。**\n"+
			"表示が短いと、まだ残すつもりのものを「消える頃です」と言い、"+
			"ビュー越しの DELETE が実体まで届きます。\n"+
			"  移行 574                     SET retention_days = %s … WHERE type = 'events'\n"+
			"  002_timescale_events.sql     add_retention_policy('events', INTERVAL '%s days')",
			display, timescale, display, timescale)
	}
}

// audit_logs は**何も消していない**ので、表示は無期限（NULL）でなければ
// ならない。`cleanAuditLogs` は `AUDIT_RETAIN_DAYS` が設定されているときだけ
// 動き、既定は 0。
//
// ★**ここは alerts より重い。** 文書上の約束は 3 年（`docs/ops/ログ管理.md`、
// `docs/enterprise/データ居住要件.md`）で、顧客向けの回答は「最低 1 年」
// （`docs/legal/セキュリティ質問票テンプレート.md`）。表は 180 日だったので、
// **約束の内側に、監査ログを消すボタンが管理画面に並んでいた**（自動では
// 消えないので、約束は偶然守られていただけ）。
//
// この検査が見るのは「既定が 0（消さない）なら、表示も無期限であること」。
// **`AUDIT_RETAIN_DAYS` を実際に設定した配備が約束を割らないようにする仕組みは
// ここには無い**（起動時の下限検査などは 2026-12-02 時点で未着手）。
func TestAuditLogRetentionDisplaySaysForeverWhileNothingDeletesIt(t *testing.T) {
	root := repoRootForDSNScan(t)

	mainCode, err := srcscan.ReadCode(filepath.Join(root, "server", "cmd", "api", "main.go"))
	if err != nil {
		t.Fatalf("cmd/api/main.go を読めません: %v", err)
	}
	reEnv := regexp.MustCompile(`getEnvInt\("AUDIT_RETAIN_DAYS",\s*(\d+)\)`)
	mEnv := reEnv.FindStringSubmatch(mainCode)
	if mEnv == nil {
		t.Fatalf("cmd/api/main.go に AUDIT_RETAIN_DAYS の既定値が見つかりません")
	}
	if mEnv[1] != "0" {
		t.Skipf("AUDIT_RETAIN_DAYS の既定が %s になりました（0 ＝ 消さない、では"+
			"なくなった）。表示を無期限にしておく根拠が消えるので、"+
			"**移行で %s 日に合わせ直してからこの検査を書き換えてください**。"+
			"この検査は走っていません", mEnv[1], mEnv[1])
	}

	migCode, err := srcscan.ReadCode(filepath.Join(root, "server", "migrations",
		"574_align_events_audit_retention_with_reality.sql"))
	if err != nil {
		t.Fatalf("移行 574 を読めません: %v", err)
	}
	// 「audit_logs の行に NULL を入れている」ことを見る。数字を入れていたら赤。
	reNull := regexp.MustCompile(`SET retention_days = NULL, updated_at = NOW\(\)\nWHERE type = 'audit_logs'`)
	if !reNull.MatchString(migCode) {
		reNum := regexp.MustCompile(`SET retention_days = (\d+), updated_at = NOW\(\)\nWHERE type = 'audit_logs'`)
		got := "（代入が見つかりません）"
		if m := reNum.FindStringSubmatch(migCode); m != nil {
			got = m[1] + " 日"
		}
		t.Errorf("audit_logs の表示が無期限になっていません（いまは %s）。\n"+
			"**何も消していないのに有限の日数を出すと、その日数が手動 purge の"+
			"境界になります**（loadPolicyCutoff）。文書上の約束は 3 年、"+
			"顧客向けの回答は最低 1 年です —— 180 日のボタンがその内側に"+
			"並んでいたのが 2026-12-02 の状態でした。\n"+
			"  cmd/api/main.go     getEnvInt(\"AUDIT_RETAIN_DAYS\", 0)  ＝ 消さない\n"+
			"  移行 574            SET retention_days = NULL … WHERE type = 'audit_logs'", got)
	}

	// 種付けの値だけを動かしていること（移行で人の意図を踏み潰さない）。
	if !strings.Contains(migCode, "retention_days IN (180, 365)") {
		t.Errorf("移行 574 が audit_logs の行を無条件に書き換えています。" +
			"**種付けの 365 と検証 EC2 の 180 のままの行だけ**を動かすこと —— " +
			"別の値は誰かが決めた結果です")
	}
}
