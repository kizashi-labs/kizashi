package scheduler

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// StaleAlertCloser closes alerts that have sat in `open` untouched for too long.
//
// **`open` は放っておくと永久に残ります。** `data_retention` の alerts は
// 終了済み（`alertstatus.Closed`）だけを条件にしているので、**open のまま
// 古くなったものは保持期間の対象外**です。誰も閉じなければ消えません。
// 保持期間をどう縮めても減りません。
//
// ここが付ける `auto_resolved` は、長いあいだ保持期間の側の綴りから
// 漏れていました (2026-09-04 に `alertstatus` へ寄せて解消)。**閉じる
// 仕組みを足したら、閉じたことを読む側も同時に見直すこと。**
//
// 検証EC2 の実測 (2026-08-30) では 280,975 件が open のままでした。中身は
// 少数の誤検知が量産されたもので、134,708 件 (48%) は EDR プラットフォーム
// 自身が動くホストの「短時間の大量プロセス生成」——Go ビルドとコンテナ起動
// そのものです。2026-04 に集中しており、そこから半年、誰も見ていません。
//
// **数が多いことより、「未対応」という言葉が意味を失うことが問題です。**
// 28 万件の中から今日の 1 件を見つけるのは、誰にもできません。
//
// ここは「調査されなかったものを、調査されなかったと記録して閉じる」だけの
// 仕事をします。**削除はしません** —— `auto_resolved` に変えるので、行も本文も
// 残り、あとから引き直せます。
type StaleAlertCloser struct {
	pool *pgxpool.Pool
	days int
	// maxSeverity より上は閉じません。0 以下なら重大度で絞りません。
	maxSeverity int
}

// staleAlertCloserDefaultDays is how long an untouched `open` alert may sit
// before this worker closes it.
//
// **既定を「無効」にはしていません。** 設定しないと効かない安全装置は、
// 設定し忘れと区別がつきません（この repo では compose が env を配って
// おらず検査が丸ごと素通りした前例があります）。90 日は「四半期を過ぎても
// 誰も触っていない」の意味で、SOC の運用でも調査可能な生イベントが
// 残っていない頃合いです。
const staleAlertCloserDefaultDays = 90

// NewStaleAlertCloser reads ALERT_AUTO_CLOSE_DAYS / ALERT_AUTO_CLOSE_MAX_SEVERITY.
//
// ALERT_AUTO_CLOSE_DAYS=0 で停止できます。**止めたいときに止められること**は
// 要ります —— 規制対応で「未対応のまま保持する」ことを求められる運用があります。
func NewStaleAlertCloser(pool *pgxpool.Pool) *StaleAlertCloser {
	days := staleAlertCloserDefaultDays
	if v := os.Getenv("ALERT_AUTO_CLOSE_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			days = n
		} else {
			// **読めなかった設定を既定で上書きして黙りません。** 「90 日で
			// 閉じるつもりが 0 だった」と「書き間違えた」は別の事実です。
			slog.Warn("ALERT_AUTO_CLOSE_DAYS を解釈できません。既定を使います",
				"value", v, "default", staleAlertCloserDefaultDays)
		}
	}
	maxSev := 0
	if v := os.Getenv("ALERT_AUTO_CLOSE_MAX_SEVERITY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			maxSev = n
		} else {
			slog.Warn("ALERT_AUTO_CLOSE_MAX_SEVERITY を解釈できません。重大度で絞りません",
				"value", v)
		}
	}
	return &StaleAlertCloser{pool: pool, days: days, maxSeverity: maxSev}
}

// Run closes stale alerts once a day, first pass 10 minutes after boot.
func (s *StaleAlertCloser) Run(ctx context.Context) {
	if s.days <= 0 {
		slog.Info("古い未対応アラートの自動クローズは停止しています (ALERT_AUTO_CLOSE_DAYS=0)")
		return
	}
	slog.Info("古い未対応アラートの自動クローズを開始します",
		"days", s.days, "max_severity", s.maxSeverity)

	timer := time.NewTimer(10 * time.Minute)
	defer timer.Stop()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			trackRun(ctx, "stale_alert_closer", s.close)
		case <-ticker.C:
			trackRun(ctx, "stale_alert_closer", s.close)
		}
	}
}

func (s *StaleAlertCloser) close(ctx context.Context) {
	// 経過は created_at ではなく updated_at で測ります。**触られた記録がある
	// ものは、触られてからの時間で数える**ため —— 調査中に status を戻した
	// アラートが、作成日が古いというだけで閉じられると、担当者の手元から
	// 消えます。
	tag, err := s.pool.Exec(ctx, `
		UPDATE alerts
		   SET status     = 'auto_resolved',
		       updated_at = NOW()
		 WHERE status     = 'open'
		   AND updated_at < NOW() - make_interval(days => $1)
		   AND ($2 <= 0 OR severity <= $2)`,
		s.days, s.maxSeverity)
	if err != nil {
		fail(ctx, err, "古い未対応アラートを閉じられませんでした",
			"days", s.days, "max_severity", s.maxSeverity)
		return
	}
	n := tag.RowsAffected()
	if n == 0 {
		return
	}
	// **閉じた件数は必ず出します。** 静かに 20 万件を閉じる仕事は、
	// あとから「いつ誰が消したのか」を追えなければ事故と区別がつきません。
	slog.Info("古い未対応アラートを閉じました",
		"件数", n, "days", s.days, "max_severity", s.maxSeverity)
}
