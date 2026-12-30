package scheduler

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/alertstatus"
)

// DataRetentionCleaner は古いデータを定期的に削除してDBサイズを管理する。
//   - alerts: 終了済み（alertstatus.Closed）で保持期間を超えたものを削除
//   - playbook_runs: 古い実行ログを削除
//   - darkweb_findings: 古い検知結果を削除
//   - ueba_anomalies: 古い UEBA 異常を削除
type DataRetentionCleaner struct {
	auditRetainDays    int // 0 = 監査ログは消さない（既定）
	pool               *pgxpool.Pool
	alertRetainDays    int // 終了済みアラートの保持日数（デフォルト180）
	playbookRetainDays int // playbook実行ログの保持日数（デフォルト180）
	darkwebRetainDays  int // ダークウェブ検知結果の保持日数（デフォルト365）
	uebaRetainDays     int // UEBA異常の保持日数（デフォルト90）
}

// NewDataRetentionCleaner はクリーナーを生成する。
// 各保持日数は 0 を指定するとデフォルト値が使用される。
// AuditRetentionFloorDays は、監査ログを消してよくなる下限（3 年）。
//
// **この数字は文書上の約束から来ている。** 容量の都合で決めてよい値ではない:
//
//	docs/ops/ログ管理.md                          監査ログ（認証・操作） 3年   法的要件対応
//	docs/enterprise/データ居住要件.md              3年間保持（技術15）「◎ 対応」
//	docs/legal/セキュリティ質問票テンプレート.md    「保存期間は最低1年間です」
//
// 顧客に出している最低線は 1 年だが、**床は強い方（3 年）に取る** —— 365 を
// 通すと、データ居住要件の「◎ 対応」を割ったまま動いてしまう。
//
// 下げるときは、**この定数ではなく先に上の 3 つの約束を変えること。**
const AuditRetentionFloorDays = 1095

// AuditRetentionOrFloor は指定日数を検査し、実際に使う値と、床で弾いたかを返す。
//
// ★**弾いたときは 0（消さない）へ寄せる。** 起動を止めない:
// 保持の設定ミスを**可用性の事故に変えてしまう**方が重い。寄せる先を
// 「消さない」にしておけば、誤設定で失われるものは無い。
// 0 以下は「消さない」。**0 に正規化して返す** —— `cleanAuditLogs` は
// `<= 0` で消さないので挙動は同じだが、負数をそのまま返すと起動ログに
// `audit_retain_days=-1` と出て、読む人が「何日で消えるのか」を測れない。
func AuditRetentionOrFloor(days int) (effective int, rejected bool) {
	if days <= 0 {
		return 0, false
	}
	if days < AuditRetentionFloorDays {
		return 0, true
	}
	return days, false
}

// WithAuditRetention sets audit_logs retention in days. 0 disables deletion.
//
// 監査ログの削除は既定で**無効**。監査は「その期間に何も無かった」ことの証拠に
// 使われるので、黙って消える既定にはしない。保持期間を決めるのは運用判断で、
// AUDIT_RETAIN_DAYS を明示的に設定したときだけ消す。
//
// ★**下限は呼び出し側ではなくここで検査する。** cmd/api だけで見ていると、
// 別の組み立て経路が増えたときに素通りする（`internal/backup` の
// retention_test.go が「env を読む関数があることと、それが使われていることは
// 別です」と書いているのと同じ形）。2026-12-02 までは下限が無く、**誰かが
// 容量のために 180 を置けば 3 年の約束を黙って割る**状態だった（表示が
// 180 日だったので、その数字を env へ写すのは自然な動きだった）。
func (c *DataRetentionCleaner) WithAuditRetention(days int) *DataRetentionCleaner {
	effective, rejected := AuditRetentionOrFloor(days)
	if rejected {
		slog.Error("監査ログの保持日数が下限を下回るため、削除を行いません",
			"requested_days", days,
			"floor_days", AuditRetentionFloorDays,
			"effective_days", effective,
			"reason", "文書上の約束は 3 年（docs/ops/ログ管理.md、"+
				"docs/enterprise/データ居住要件.md）。顧客向けの回答は最低 1 年"+
				"（docs/legal/セキュリティ質問票テンプレート.md）。"+
				"短くするなら先に約束の側を変えること")
	}
	c.auditRetainDays = effective
	return c
}

func NewDataRetentionCleaner(pool *pgxpool.Pool, alertDays, playbookDays, darkwebDays int) *DataRetentionCleaner {
	if alertDays <= 0 {
		alertDays = 180
	}
	if playbookDays <= 0 {
		playbookDays = 180
	}
	if darkwebDays <= 0 {
		darkwebDays = 365
	}
	return &DataRetentionCleaner{
		pool:               pool,
		alertRetainDays:    alertDays,
		playbookRetainDays: playbookDays,
		darkwebRetainDays:  darkwebDays,
		uebaRetainDays:     90,
	}
}

// WithUEBARetention sets ueba_anomalies retention in days. 0 以下は既定の90日。
//
// **この表には保持期間がまったく無かった。** 検証環境では4週間で 602,743 行 /
// 295MB まで伸び、insider_threat_handler.ListUsers がその全件を GROUP BY して
// いた (実測 9.0 秒)。異常の生成量そのものは検知側で畳んだが、生成量を絞る話と
// 溜め続ける話は別なので、両方要る。
func (c *DataRetentionCleaner) WithUEBARetention(days int) *DataRetentionCleaner {
	if days > 0 {
		c.uebaRetainDays = days
	}
	return c
}

// Run は毎日午前2:00にクリーンアップを実行する。
func (c *DataRetentionCleaner) Run(ctx context.Context) {
	slog.Info("DataRetentionCleaner: 開始",
		"alert_retain_days", c.alertRetainDays,
		"playbook_retain_days", c.playbookRetainDays,
	)

	// 起動後5分で初回実行（DB起動直後の負荷を避ける）
	select {
	case <-ctx.Done():
		return
	case <-time.After(5 * time.Minute):
		trackRun(ctx, "data_retention_cleaner", c.runOnce)
	}

	for {
		now := time.Now()
		next := time.Date(now.Year(), now.Month(), now.Day(), 2, 0, 0, 0, now.Location())
		if !next.After(now) {
			next = next.Add(24 * time.Hour)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(next.Sub(now)):
			trackRun(ctx, "data_retention_cleaner", c.runOnce)
		}
	}
}

func (c *DataRetentionCleaner) runOnce(ctx context.Context) {
	slog.Info("DataRetentionCleaner: クリーンアップ開始")
	c.cleanAlerts(ctx)
	c.cleanPlaybookRuns(ctx)
	c.cleanDarkwebFindings(ctx)
	c.cleanAuditLogs(ctx)
	c.cleanUEBAAnomalies(ctx)
	slog.Info("DataRetentionCleaner: クリーンアップ完了")
}

// cleanAlerts は「もう終わっている」アラートを保持期間後に削除する。
// open/investigating のアラートは削除しない。
//
// **対象の綴りは `alertstatus.Closed` から取ります。** ここは長いあいだ
// `'resolved','false_positive','closed'` を手書きしていて、`auto_resolved`
// が漏れていました —— `stale_alert_closer` が閉じた分は**保持期間を
// いくら縮めても永久に消えません**。実測 (2026-09-04、検証EC2) で
// 161,393 件が該当し、`updated_at` の最古は 2026-08-03 でした
// （まだ 90 日に達していないので、削除実績が無いことは表に出ていません）。
func (c *DataRetentionCleaner) cleanAlerts(ctx context.Context) {
	cutoff := time.Now().AddDate(0, 0, -c.alertRetainDays)
	d := batchedDelete{
		batch: alertDeleteBatch,
		round: alertDeleteRound,
		pause: alertDeletePause,
		fetch: func(ctx context.Context, limit int) ([]string, error) {
			rows, err := c.pool.Query(ctx, `
				SELECT id::text FROM alerts
				WHERE status IN (`+alertstatus.ClosedSQL+`)
				  AND updated_at < $1
				ORDER BY id
				LIMIT $2`,
				cutoff, limit,
			)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			var ids []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return nil, err
				}
				ids = append(ids, id)
			}
			return ids, rows.Err()
		},
		// 引いてから消すまでの間に開き直された（状態が変わった・触られた）
		// アラートは消さない。述語を DELETE の側でもう一度かける。
		delete: func(ctx context.Context, ids []string) (int64, error) {
			tag, err := c.pool.Exec(ctx, `
				DELETE FROM alerts
				WHERE id = ANY($1::uuid[])
				  AND status IN (`+alertstatus.ClosedSQL+`)
				  AND updated_at < $2`,
				ids, cutoff,
			)
			if err != nil {
				return 0, err
			}
			return tag.RowsAffected(), nil
		},
		sleep: sleepCtx,
	}
	deleted, err := d.run(ctx)
	if err != nil {
		// 途中まで消した分は消えている。何件消したかを必ず添える。
		fail(ctx, err, "DataRetentionCleaner: アラート削除に失敗しました",
			"deleted_before_failure", deleted)
		return
	}
	if deleted > 0 {
		slog.Info("DataRetentionCleaner: 古いアラートを削除しました",
			"deleted", deleted,
			"older_than_days", c.alertRetainDays,
		)
	}
}

// 保持期間のアラート削除の刻み。
//
// **1 文で消すと、境界を越えた分を 1 つのトランザクションで消す。** 実測
// (2026-12-11、検証 EC2): 終了済みのアラートで updated_at が 150 日を超えるのは
// 36.8 万件、レビュー時点の見積もりで約 79 万件が今後数日で 180 日の線を越える。
// 1 文の DELETE はその全部の行ロックと、ON DELETE CASCADE の先
// （alert_status_changes・alert_comments・sla_tracking）の削除を 1 つの
// トランザクションに抱え、その間 WAL を一気に書く。走るのは毎日 02:00 と、
// **api の起動 5 分後**（入れ替えの直後）である。
//
// ★**刻みを「LIMIT 付きの DELETE を繰り返す」で作らないこと。** alerts には
// updated_at の索引が無く、対象の抽出は毎回 Seq Scan になる（検証 EC2 の
// EXPLAIN、約 16 万ブロック）。刻みの数だけ全表を読むことになる。だから
// **1 回の走査で id を alertDeleteRound 件まで引き**、それを alertDeleteBatch 件
// ずつ消す。走査は 1 日 1 回（溜まっているときだけ数回）で済む。
const (
	alertDeleteBatch = 1000
	alertDeleteRound = 100_000
	alertDeletePause = 100 * time.Millisecond
)

// batchedDelete は、対象の id を 1 回の走査でまとめて引き、小さな刻みに分けて
// 消す。刻みの間は pause だけ空ける（他の書き込みに順番を譲る）。
//
// fetch は id の昇順で最大 limit 件を返す。limit 件ちょうど返ったら、まだ残って
// いるとみなしてもう 1 周引く。
type batchedDelete struct {
	batch  int
	round  int
	pause  time.Duration
	fetch  func(ctx context.Context, limit int) ([]string, error)
	delete func(ctx context.Context, ids []string) (int64, error)
	sleep  func(ctx context.Context, d time.Duration) error
}

// run は消した件数の合計を返す。途中で失敗したときも、それまでに消した件数を返す。
func (b batchedDelete) run(ctx context.Context) (int64, error) {
	var total int64
	first := true
	for {
		ids, err := b.fetch(ctx, b.round)
		if err != nil {
			return total, err
		}
		if len(ids) == 0 {
			return total, nil
		}
		var thisRound int64
		for start := 0; start < len(ids); start += b.batch {
			if !first {
				if err := b.sleep(ctx, b.pause); err != nil {
					return total, err
				}
			}
			first = false
			end := start + b.batch
			if end > len(ids) {
				end = len(ids)
			}
			n, err := b.delete(ctx, ids[start:end])
			total += n
			thisRound += n
			if err != nil {
				return total, err
			}
		}
		// 引いた分を全部消し終えた。満杯でなければ残りは無い。
		//
		// ★**1 件も消せなかった周は打ち切る。** 引いた id がどれも DELETE の述語に
		// 当たらない（例: 引いた直後に全部開き直された）と、次の周も同じ id を
		// 引いて永久に回る。
		if len(ids) < b.round || thisRound == 0 {
			return total, nil
		}
	}
}

// sleepCtx は d だけ待つ。ctx が先に終われば ctx.Err() を返す。
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// cleanPlaybookRuns は古いPlaybook実行ログを削除する。
func (c *DataRetentionCleaner) cleanPlaybookRuns(ctx context.Context) {
	cutoff := time.Now().AddDate(0, 0, -c.playbookRetainDays)
	tag, err := c.pool.Exec(ctx, `
		DELETE FROM playbook_runs
		WHERE ran_at < $1`,
		cutoff,
	)
	if err != nil {
		fail(ctx, err, "DataRetentionCleaner: Playbook実行ログ削除に失敗しました")
		return
	}
	deleted := tag.RowsAffected()
	if deleted > 0 {
		slog.Info("DataRetentionCleaner: 古いPlaybook実行ログを削除しました",
			"deleted", deleted,
			"older_than_days", c.playbookRetainDays,
		)
	}
}

// cleanDarkwebFindings は古いダークウェブ検知結果を削除する。
func (c *DataRetentionCleaner) cleanDarkwebFindings(ctx context.Context) {
	cutoff := time.Now().AddDate(0, 0, -c.darkwebRetainDays)
	tag, err := c.pool.Exec(ctx, `
		DELETE FROM darkweb_findings
		WHERE found_at < $1`,
		cutoff,
	)
	if err != nil {
		fail(ctx, err, "DataRetentionCleaner: ダークウェブ検知結果削除に失敗しました")
		return
	}
	deleted := tag.RowsAffected()
	if deleted > 0 {
		slog.Info("DataRetentionCleaner: 古いダークウェブ検知結果を削除しました",
			"deleted", deleted,
			"older_than_days", c.darkwebRetainDays,
		)
	}
}

// cleanAuditLogs は AUDIT_RETAIN_DAYS が設定されているときだけ古い監査ログを消す。
func (c *DataRetentionCleaner) cleanAuditLogs(ctx context.Context) {
	if c.auditRetainDays <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -c.auditRetainDays)
	tag, err := c.pool.Exec(ctx, `
		DELETE FROM audit_logs
		WHERE created_at < $1`,
		cutoff,
	)
	if err != nil {
		fail(ctx, err, "DataRetentionCleaner: 監査ログ削除に失敗しました")
		return
	}
	if deleted := tag.RowsAffected(); deleted > 0 {
		slog.Info("DataRetentionCleaner: 古い監査ログを削除しました",
			"deleted", deleted,
			"older_than_days", c.auditRetainDays,
		)
	}
}

// cleanUEBAAnomalies は保持期間を過ぎた UEBA 異常を削除する。
//
// status は見ない。alerts と違って ueba_anomalies に「対応中」の概念は無く、
// false_positive も「もう見なくてよい」印なので、残す理由がある状態が無い。
func (c *DataRetentionCleaner) cleanUEBAAnomalies(ctx context.Context) {
	cutoff := time.Now().AddDate(0, 0, -c.uebaRetainDays)
	tag, err := c.pool.Exec(ctx, `
		DELETE FROM ueba_anomalies
		WHERE created_at < $1`,
		cutoff,
	)
	if err != nil {
		fail(ctx, err, "DataRetentionCleaner: UEBA異常の削除に失敗しました")
		return
	}
	if deleted := tag.RowsAffected(); deleted > 0 {
		slog.Info("DataRetentionCleaner: 古いUEBA異常を削除しました",
			"deleted", deleted,
			"older_than_days", c.uebaRetainDays,
		)
	}
}
