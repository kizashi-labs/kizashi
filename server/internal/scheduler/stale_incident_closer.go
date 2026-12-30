package scheduler

import (
	"context"
	"log/slog"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/alertstatus"
)

// StaleIncidentCloser closes incidents that nobody has touched for too long.
//
// **`alerts` には `StaleAlertCloser` があり、`incidents` には無い。**
// 同じ理由で同じことが起きます —— 誰も閉じなければ永久に残り、保持期間も
// 「終わっている」ものしか見ないので減りません。
//
// 検証EC2 の実測 (2026-09-06):
//
//	インシデント 217 件 / **解決済み 0 件**（2026-04-05 以降ずっと）
//	severity 10  29 件      severity 9  96 件
//	生成ペース   7月 37 → 8月 116 → 9月は5日で 61（月 350 件相当）
//
// 5 か月で一度も閉じられていません。**数が多いことより、「未解決」という
// 言葉が意味を失うことが問題です** —— `StaleAlertCloser` を入れた時と
// 同じ状況です（あちらは 280,975 件）。
//
// ## `alerts` と違う点が 2 つあります
//
// **1. `auto_resolved` が使えません。** `incidents.status` の CHECK は
// 5 値だけを許し、`auto_resolved` はありません:
//
//	open / investigating / contained / resolved / closed
//
// 状態を足すには migration と、読み出し側 25 か所の見直しが要ります
// （`alertstatus.IncidentClosed` に寄せたばかりです）。**ここでは足しません。**
// 代わりに `closed` にし、**説明欄に印を書きます** —— `IncidentEscalator`
// が既に同じ形で追記しており、後から `description LIKE` で引けます。
//
// 「人が閉じた」と「仕組みが閉じた」を区別できることは要ります。区別が
// 付かないと、**自動で閉じた分まで「対応済み」として実績に数えられます。**
//
// **2. `open` 以外も対象にします。** `alerts` は `status = 'open'` だけを
// 閉じますが、incidents には `investigating` と `contained` があります。
// どちらも「終わっていない」側で、**放置されれば同じように積み上がります**
// —— 実測でも `investigating` の 3 件が 2026-04 から動いていません。
//
// ## 閉じない、消さない
//
// 削除はしません。`closed` に変えるので行も本文も残り、あとから引き直せます。
type StaleIncidentCloser struct {
	pool *pgxpool.Pool
	days int
	// maxSeverity より上は閉じません。0 以下なら重大度で絞りません。
	maxSeverity int
}

// staleIncidentCloserDefaultDays — 触られていない incident を閉じるまでの日数。
//
// **既定を「無効」にはしていません。** 設定しないと効かない安全装置は、
// 設定し忘れと区別がつきません（この repo では compose が env を配って
// おらず検査が丸ごと素通りした前例があります）。
//
// 90 日は `StaleAlertCloser` と同じ「四半期を過ぎても誰も触っていない」の
// 意味で、生イベントの保持期間 (90 日) とも揃います —— **それより古い
// インシデントは、調べようにも元のイベントが残っていません。**
const staleIncidentCloserDefaultDays = 90

// staleIncidentCloserDefaultMaxSeverity — 既定でこの重大度までを閉じます。
//
// **`alerts` 側は既定で重大度を絞りません (0 = 全部)。incidents は絞ります。**
// 1 件のインシデントは複数のアラートを束ねたもので、重大度 9-10 は
// 「まだ誰も見ていない重大事案」を意味します。実測で 125 件あり、その
// すべてを 90 日で自動的に閉じるのは、**未対応を減らすのではなく
// 見えなくする**ことです。
//
// 8 以下に限れば、実測 217 件のうち対象は 92 件。残る 125 件は
// **開いたまま残り、開いていることが見え続けます。**
const staleIncidentCloserDefaultMaxSeverity = 8

// autoClosedIncidentMark — 自動で閉じたことを説明欄に残す印。
//
// **`IncidentEscalator` と同じ形です。** 状態を足せない以上、ここでしか
// 区別を残せません。`LIKE '%[自動クローズ]%'` で引けます。
const autoClosedIncidentMark = "[自動クローズ]"

// NewStaleIncidentCloser reads INCIDENT_AUTO_CLOSE_DAYS /
// INCIDENT_AUTO_CLOSE_MAX_SEVERITY.
//
// `INCIDENT_AUTO_CLOSE_DAYS=0` で停止できます。**止めたいときに止められる
// こと**は要ります —— 規制対応で「未対応のまま保持する」ことを求められる
// 運用があります。
func NewStaleIncidentCloser(pool *pgxpool.Pool) *StaleIncidentCloser {
	days := staleIncidentCloserDefaultDays
	if v := os.Getenv("INCIDENT_AUTO_CLOSE_DAYS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			days = n
		} else {
			// **読めなかった設定を既定で上書きして黙りません。**
			// 「90 日で閉じるつもりが 0 だった」と「書き間違えた」は
			// 別の事実です。
			slog.Warn("INCIDENT_AUTO_CLOSE_DAYS を解釈できません。既定を使います",
				"value", v, "default", staleIncidentCloserDefaultDays)
		}
	}
	maxSev := staleIncidentCloserDefaultMaxSeverity
	if v := os.Getenv("INCIDENT_AUTO_CLOSE_MAX_SEVERITY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			maxSev = n
		} else {
			slog.Warn("INCIDENT_AUTO_CLOSE_MAX_SEVERITY を解釈できません。既定を使います",
				"value", v, "default", staleIncidentCloserDefaultMaxSeverity)
		}
	}
	return &StaleIncidentCloser{pool: pool, days: days, maxSeverity: maxSev}
}

// Run closes stale incidents once a day, first pass 10 minutes after boot.
func (s *StaleIncidentCloser) Run(ctx context.Context) {
	if s.days <= 0 {
		slog.Info("古い未解決インシデントの自動クローズは無効です（INCIDENT_AUTO_CLOSE_DAYS=0）")
		return
	}
	slog.Info("古い未解決インシデントの自動クローズを開始しました",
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
			trackRun(ctx, "stale_incident_closer", s.close)
		case <-ticker.C:
			trackRun(ctx, "stale_incident_closer", s.close)
		}
	}
}

func (s *StaleIncidentCloser) close(ctx context.Context) {
	// 経過は `created_at` ではなく `updated_at` で測ります。**触られた記録が
	// あるものは、触られてからの時間で数える**ため —— 調査中に状態を戻した
	// インシデントが、作成日が古いというだけで閉じられると、担当者の手元から
	// 消えます。
	//
	// `resolved_at` も入れます。入れないと、閉じたのに「いつ終わったか」が
	// 空のままになり、MTTR の集計から静かに落ちます。
	tag, err := s.pool.Exec(ctx, `
		UPDATE incidents
		   SET status      = 'closed',
		       resolved_at = COALESCE(resolved_at, NOW()),
		       description = COALESCE(description, '') || $3,
		       updated_at  = NOW()
		 WHERE status     NOT IN (`+alertstatus.IncidentClosedSQL+`)
		   AND updated_at < NOW() - make_interval(days => $1)
		   AND ($2 <= 0 OR severity <= $2)`,
		s.days, s.maxSeverity,
		"\n\n"+autoClosedIncidentMark+" "+time.Now().Format("2006-01-02 15:04:05")+
			": 誰も触らないまま保持期間を過ぎたため自動的に閉じました。"+
			"調査されなかったという記録で、対応済みではありません。")
	if err != nil {
		fail(ctx, err, "古い未解決インシデントを閉じられませんでした",
			"days", s.days, "max_severity", s.maxSeverity)
		return
	}
	n := tag.RowsAffected()
	if n == 0 {
		return
	}
	// **閉じた件数は必ず出します。** 静かに閉じる仕事は、あとから
	// 「いつ誰が閉じたのか」を追えなければ事故と区別がつきません。
	slog.Info("古い未解決インシデントを閉じました",
		"件数", n, "days", s.days, "max_severity", s.maxSeverity)
}
