// Package scheduler provides background workers for the EDR platform.
package scheduler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/mailhdr"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/smtpx"
	"github.com/edr-platform/server/internal/store"
)

// smtpCfg holds SMTP connection settings read from environment variables.
type smtpCfg struct {
	host     string
	port     int
	username string
	password string
	from     string
}

func smtpFromEnv() smtpCfg {
	port := 587
	if p := os.Getenv("SMTP_PORT"); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	from := os.Getenv("SMTP_FROM")
	if from == "" {
		from = os.Getenv("SMTP_USERNAME")
	}
	return smtpCfg{
		host:     os.Getenv("SMTP_HOST"),
		port:     port,
		username: os.Getenv("SMTP_USERNAME"),
		password: os.Getenv("SMTP_PASSWORD"),
		from:     from,
	}
}

// ReportScheduler polls for due report schedules and delivers them by email.
type ReportScheduler struct {
	scheduleStore *store.ReportScheduleStore
	pool          *pgxpool.Pool
	smtp          smtpCfg
}

// NewReportScheduler creates a ReportScheduler that reads SMTP config from
// environment variables (SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD,
// SMTP_FROM).
func NewReportScheduler(
	scheduleStore *store.ReportScheduleStore,
	pool *pgxpool.Pool,
) *ReportScheduler {
	return &ReportScheduler{
		scheduleStore: scheduleStore,
		pool:          pool,
		smtp:          smtpFromEnv(),
	}
}

// Run starts the scheduler loop. Designed to be called as a goroutine.
func (s *ReportScheduler) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	slog.Info("レポートスケジューラー起動 (メール配信)")
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "report_scheduler", s.processDue)
		}
	}
}

func (s *ReportScheduler) processDue(ctx context.Context) {
	due, err := s.scheduleStore.GetDue(ctx)
	if err != nil {
		fail(ctx, err, "期限切れレポートの取得に失敗しました")
		return
	}
	for _, sched := range due {
		sent, err := s.deliver(ctx, sched)
		if err != nil {
			fail(ctx, err, "レポートメール送信に失敗しました", "id", sched.ID, "name", sched.Name)
		}
		// Always advance next_run_at so the record is not re-processed in a
		// tight loop even when delivery failed.
		next := store.ComputeNextRun(sched, time.Now().UTC())
		if err := s.scheduleStore.MarkRun(ctx, sched.ID, next, sent > 0); err != nil {
			fail(ctx, err, "MarkRunに失敗しました", "id", sched.ID)
		}
	}
}

// deliver はレポートを作って全宛先へ送り、届けられた宛先の数を返す。
// 0 のときは「前回送信」を進めない（送っていないものを送ったと見せない）。
func (s *ReportScheduler) deliver(ctx context.Context, sched *store.ReportSchedule) (int, error) {
	if s.smtp.host == "" {
		slog.Warn("SMTP_HOSTが未設定のためレポートメール送信をスキップしました", "id", sched.ID)
		return 0, nil
	}
	if len(sched.Recipients) == 0 {
		slog.Debug("受信者なしのためレポートをスキップしました", "id", sched.ID)
		return 0, nil
	}

	body, err := s.generateReport(ctx, sched)
	if err != nil {
		return 0, fmt.Errorf("レポート生成失敗: %w", err)
	}

	subject := fmt.Sprintf("[EDR Report] %s - %s", sched.Name, time.Now().UTC().Format("2006-01-02"))
	htmlBody := buildReportEmail(sched, body)

	sent := 0
	var lastErr error
	for _, recipient := range sched.Recipients {
		if err := s.sendEmail(ctx, recipient, subject, htmlBody); err != nil {
			fail(ctx, err, "レポートメール送信失敗", "to", recipient)
			lastErr = err
		} else {
			sent++
			slog.Info("レポートメールを送信しました", "to", recipient, "schedule", sched.Name)
		}
	}
	return sent, lastErr
}

// generateReport builds a plain-text report body for the given schedule.
func (s *ReportScheduler) generateReport(ctx context.Context, sched *store.ReportSchedule) (string, error) {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("レポート名: %s\n", sched.Name))
	sb.WriteString(fmt.Sprintf("種別: %s\n", sched.ReportType))
	sb.WriteString(fmt.Sprintf("頻度: %s\n", sched.Frequency))
	sb.WriteString(fmt.Sprintf("生成日時: %s\n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString("─────────────────────────────────\n\n")

	// ★集計は予定を作ったテナントの行だけで作ります（migration 545）。以前は
	// どの集計にもテナントの条件が無く、全社のアラート・端末・インシデントを
	// 予定の宛先へ送っていました。テナントの分からない予定からは作りません。
	tid := sched.TenantID
	if tid == "" {
		return "", fmt.Errorf("予定 %s にテナントがありません", sched.ID)
	}

	switch sched.ReportType {
	case "alert_summary":
		rows, err := s.pool.Query(ctx,
			`SELECT severity, COUNT(*) FROM alerts
			 WHERE created_at >= NOW() - INTERVAL '24 hours' AND tenant_id = $1::uuid
			 GROUP BY severity ORDER BY severity`, tid)
		if err != nil {
			return "", fmt.Errorf("アラートクエリ失敗: %w", err)
		}
		defer rows.Close()
		sb.WriteString("過去24時間のアラートサマリー:\n")
		any := false
		for rows.Next() {
			any = true
			var sev string
			var cnt int
			if err := rows.Scan(&sev, &cnt); err != nil {
				continue
			}
			sb.WriteString(fmt.Sprintf("  %s: %d件\n", sev, cnt))
		}
		if err := rows.Err(); err != nil {
			return "", fmt.Errorf("アラート一覧の走査に失敗しました: %w", err)
		}
		if !any {
			sb.WriteString("  (アラートなし)\n")
		}

	case "agent_status":
		rows, err := s.pool.Query(ctx,
			`SELECT status, COUNT(*) FROM agents WHERE tenant_id = $1::uuid AND `+agentstatus.NotGoneSQL+` GROUP BY status ORDER BY status`, tid)
		if err != nil {
			return "", fmt.Errorf("エージェントクエリ失敗: %w", err)
		}
		defer rows.Close()
		sb.WriteString("エージェント状態:\n")
		any := false
		for rows.Next() {
			any = true
			var status string
			var cnt int
			if err := rows.Scan(&status, &cnt); err != nil {
				continue
			}
			sb.WriteString(fmt.Sprintf("  %s: %d台\n", status, cnt))
		}
		if err := rows.Err(); err != nil {
			return "", fmt.Errorf("エージェント一覧の走査に失敗しました: %w", err)
		}
		if !any {
			sb.WriteString("  (エージェントなし)\n")
		}

	case "threat_report":
		rows, err := s.pool.Query(ctx,
			`SELECT status, COUNT(*) FROM incidents WHERE tenant_id = $1::uuid GROUP BY status ORDER BY status`, tid)
		if err != nil {
			return "", fmt.Errorf("インシデントクエリ失敗: %w", err)
		}
		defer rows.Close()
		sb.WriteString("インシデント状況:\n")
		any := false
		for rows.Next() {
			any = true
			var status string
			var cnt int
			if err := rows.Scan(&status, &cnt); err != nil {
				continue
			}
			sb.WriteString(fmt.Sprintf("  %s: %d件\n", status, cnt))
		}
		if err := rows.Err(); err != nil {
			return "", fmt.Errorf("インシデント一覧の走査に失敗しました: %w", err)
		}
		if !any {
			sb.WriteString("  (インシデントなし)\n")
		}

	case "daily_summary":
		// Open incident count
		var openCount int
		err := s.pool.QueryRow(ctx,
			`SELECT COUNT(*) FROM incidents WHERE tenant_id = $1::uuid AND status NOT IN (`+alertstatus.IncidentClosedSQL+`)`, tid).
			Scan(&openCount)
		if err != nil {
			return "", fmt.Errorf("オープンインシデントクエリ失敗: %w", err)
		}
		sb.WriteString(fmt.Sprintf("オープンインシデント数: %d件\n\n", openCount))

		// Agent health
		agentRows, err := s.pool.Query(ctx,
			`SELECT status, COUNT(*) FROM agents WHERE tenant_id = $1::uuid AND `+agentstatus.NotGoneSQL+` GROUP BY status ORDER BY status`, tid)
		if err != nil {
			return "", fmt.Errorf("エージェント状態クエリ失敗: %w", err)
		}
		defer agentRows.Close()
		sb.WriteString("エージェント状態:\n")
		anyAgent := false
		for agentRows.Next() {
			anyAgent = true
			var status string
			var cnt int
			if err := agentRows.Scan(&status, &cnt); err != nil {
				continue
			}
			sb.WriteString(fmt.Sprintf("  %s: %d台\n", status, cnt))
		}
		if err := agentRows.Err(); err != nil {
			return "", fmt.Errorf("エージェント集計の走査に失敗しました: %w", err)
		}
		if !anyAgent {
			sb.WriteString("  (エージェントなし)\n")
		}
		sb.WriteString("\n")

		// Top alerts last 24h
		// alerts に rule_name 列は無い。ルール名は rules から JOIN で引き、
		// 紐付かないもの (組み込み検知器は rule_id を埋めない) は title で
		// まとめる。title は NOT NULL なので表示名が空になることはない。
		alertRows, err := s.pool.Query(ctx,
			`SELECT COALESCE(NULLIF(r.name,''), al.title) AS rule_name, COUNT(*) cnt
			 FROM alerts al
			 LEFT JOIN rules r ON r.id = al.rule_id
			 WHERE al.created_at >= NOW() - INTERVAL '24 hours' AND al.tenant_id = $1::uuid
			 GROUP BY 1 ORDER BY cnt DESC LIMIT 5`, tid)
		if err != nil {
			return "", fmt.Errorf("トップアラートクエリ失敗: %w", err)
		}
		defer alertRows.Close()
		sb.WriteString("過去24時間のトップアラート (最大5件):\n")
		anyAlert := false
		for alertRows.Next() {
			anyAlert = true
			var ruleName string
			var cnt int
			if err := alertRows.Scan(&ruleName, &cnt); err != nil {
				continue
			}
			sb.WriteString(fmt.Sprintf("  %s: %d件\n", ruleName, cnt))
		}
		if err := alertRows.Err(); err != nil {
			return "", fmt.Errorf("アラート集計の走査に失敗しました: %w", err)
		}
		if !anyAlert {
			sb.WriteString("  (アラートなし)\n")
		}

	case "compliance":
		// この節には3つの誤りがありました。列名は setting_value ではなく value
		// (42703 で文ごと拒否)、キーは 'compliance_status' ではなく
		// 'admin.compliance.status'、そして中身は文字列ではなく
		// {nist_csf:{管理策→状態}, iso_27001:{...}, last_assessed} という JSON です。
		// 3つとも直さないと、この節は毎回「コンプライアンスデータなし」でした。
		var raw []byte
		err := s.pool.QueryRow(ctx,
			`SELECT value FROM system_settings WHERE key = $1`, complianceStatusSettingKey).
			Scan(&raw)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			sb.WriteString("コンプライアンス状況:\n  コンプライアンスデータなし\n")
		case err != nil:
			// 読めなかったことを「データなし」と書いて送らない。
			return "", fmt.Errorf("コンプライアンス状況の取得に失敗しました: %w", err)
		default:
			sb.WriteString(summarizeComplianceStatus(ctx, raw))
		}

	default:
		return "", fmt.Errorf("レポートの種別 %q は作れません", sched.ReportType)
	}

	sb.WriteString("\n\nEDR Platform 自動レポートシステム\n")
	return sb.String(), nil
}

// complianceStatusSettingKey is the system_settings key the compliance console
// writes to. It must stay in step with handlers.complianceStatusKey — reading a
// different key here is how this section came to report "no data" forever.
const complianceStatusSettingKey = "admin.compliance.status"

// complianceStatusLabels renders the four control states the console stores.
// An unrecognised state is passed through rather than dropped, so a state added
// to the console shows up as itself instead of vanishing from the total.
var complianceStatusLabels = map[string]string{
	"implemented":     "実装済み",
	"partial":         "一部実装",
	"not_implemented": "未実装",
	"not_applicable":  "対象外",
}

// complianceFrameworks are the frameworks the console assesses, in report order.
var complianceFrameworks = []struct{ key, label string }{
	{"nist_csf", "NIST CSF"},
	{"iso_27001", "ISO 27001"},
}

// summarizeComplianceStatus turns the stored assessment into report text: one
// line per framework counting controls by state, plus the assessment date.
//
// It counts rather than dumping the JSON because the stored object holds one
// entry per control — 20-odd for NIST CSF alone — and pasting that into a
// scheduled email is not a report.
func summarizeComplianceStatus(ctx context.Context, raw []byte) string {
	var doc struct {
		NIST         map[string]string `json:"nist_csf"`
		ISO          map[string]string `json:"iso_27001"`
		LastAssessed string            `json:"last_assessed"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		fail(ctx, err, "report: コンプライアンス状況の解析に失敗しました")
		return "コンプライアンス状況:\n  コンプライアンスデータなし\n"
	}
	byFramework := map[string]map[string]string{
		"nist_csf":  doc.NIST,
		"iso_27001": doc.ISO,
	}

	var sb strings.Builder
	sb.WriteString("コンプライアンス状況:\n")
	any := false
	for _, fw := range complianceFrameworks {
		controls := byFramework[fw.key]
		if len(controls) == 0 {
			continue
		}
		any = true
		counts := map[string]int{}
		for _, state := range controls {
			counts[state]++
		}
		// Ordered so two reports of the same assessment read the same way.
		parts := make([]string, 0, len(counts))
		for _, state := range []string{"implemented", "partial", "not_implemented", "not_applicable"} {
			if n := counts[state]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d件", complianceStatusLabels[state], n))
				delete(counts, state)
			}
		}
		for state, n := range counts {
			parts = append(parts, fmt.Sprintf("%s %d件", state, n))
		}
		sb.WriteString(fmt.Sprintf("  %s (%d管理策): %s\n",
			fw.label, len(controls), strings.Join(parts, " / ")))
	}
	if !any {
		return "コンプライアンス状況:\n  コンプライアンスデータなし\n"
	}
	if doc.LastAssessed != "" {
		sb.WriteString(fmt.Sprintf("  最終評価日: %s\n", doc.LastAssessed))
	}
	return sb.String()
}

// buildReportEmail wraps plain-text content in a dark-branded Kizashi HTML layout.
func buildReportEmail(sched *store.ReportSchedule, textBody string) string {
	baseURL := os.Getenv("EDR_BASE_URL")
	if baseURL == "" {
		baseURL = "#"
	}
	generatedAt := time.Now().UTC().Format("2006-01-02 15:04:05 UTC")

	var buf bytes.Buffer
	buf.WriteString(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Kizashi — 定期レポート</title>
</head>
<body style="margin:0;padding:0;background:#f0f2f5;font-family:'Segoe UI',Arial,sans-serif">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#f0f2f5;padding:32px 0">
    <tr>
      <td align="center">
        <table width="620" cellpadding="0" cellspacing="0" style="max-width:620px;width:100%">

          <!-- Header -->
          <tr>
            <td style="background:#0a0f1e;padding:20px 28px;border-radius:8px 8px 0 0">
              <table width="100%" cellpadding="0" cellspacing="0">
                <tr>
                  <td style="width:44px;vertical-align:middle">
                    <div style="width:40px;height:40px;background:#e8002d;border-radius:6px;
                                text-align:center;line-height:40px;font-size:22px;
                                font-weight:900;color:#ffffff;letter-spacing:-1px">N</div>
                  </td>
                  <td style="padding-left:14px;vertical-align:middle">
                    <span style="color:#ffffff;font-size:18px;font-weight:700;
                                 letter-spacing:0.3px">Kizashi</span>
                    <span style="color:#8892a4;font-size:14px;font-weight:400"> — 定期レポート</span>
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Subtitle bar -->
          <tr>
            <td style="background:#111827;padding:12px 28px;border-left:4px solid #e8002d">
              <span style="color:#e8002d;font-size:13px;font-weight:600;
                           text-transform:uppercase;letter-spacing:0.8px">`)
	buf.WriteString(html.EscapeString(sched.ReportType))
	buf.WriteString(`</span>
              <span style="color:#d1d5db;font-size:15px;font-weight:600;margin-left:10px">`)
	buf.WriteString(html.EscapeString(sched.Name))
	buf.WriteString(`</span>
            </td>
          </tr>

          <!-- Body -->
          <tr>
            <td style="background:#ffffff;padding:28px 28px 20px">
              <p style="margin:0 0 6px;font-size:12px;color:#9ca3af">
                生成日時: `)
	buf.WriteString(generatedAt)
	buf.WriteString(`
              </p>
              <hr style="border:none;border-top:1px solid #e5e7eb;margin:14px 0 18px">
              <pre style="margin:0;font-size:13px;line-height:1.75;color:#1f2937;
                          white-space:pre-wrap;word-break:break-word;
                          font-family:'Courier New',Courier,monospace;
                          background:#f9fafb;border:1px solid #e5e7eb;
                          border-radius:6px;padding:16px">`)
	// アラートの題名など、端末から来た文字列が入る。
	buf.WriteString(html.EscapeString(textBody))
	buf.WriteString(`</pre>
            </td>
          </tr>

          <!-- CTA -->
          <tr>
            <td style="background:#ffffff;padding:0 28px 28px;text-align:center">
              <a href="`)
	buf.WriteString(baseURL)
	buf.WriteString(`"
                 style="display:inline-block;background:#e8002d;color:#ffffff;
                        font-size:14px;font-weight:700;text-decoration:none;
                        padding:12px 32px;border-radius:6px;letter-spacing:0.3px;
                        margin-top:8px">
                ダッシュボードを開く
              </a>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td style="background:#0a0f1e;padding:16px 28px;border-radius:0 0 8px 8px;
                       text-align:center">
              <p style="margin:0;font-size:11px;color:#4b5563;line-height:1.6">
                このメールは Kizashi から自動送信されています。<br>
                心当たりのない場合はシステム管理者にお問い合わせください。
              </p>
            </td>
          </tr>

        </table>
      </td>
    </tr>
  </table>
</body>
</html>`)
	return buf.String()
}

// sendEmail delivers a single HTML email using STARTTLS (matching the pattern
// used by notification.EmailNotifier).
func (s *ReportScheduler) sendEmail(ctx context.Context, to, subject, htmlBody string) error {
	addr := fmt.Sprintf("%s:%d", s.smtp.host, s.smtp.port)

	var msg bytes.Buffer
	msg.WriteString("From: " + mailhdr.From("EDR Platform", s.smtp.from) + "\r\n")
	msg.WriteString(fmt.Sprintf("To: %s\r\n", mailhdr.Sanitize(to)))
	msg.WriteString(fmt.Sprintf("Subject: %s\r\n", mailhdr.Sanitize(subject)))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	msg.WriteString("\r\n")
	msg.WriteString(htmlBody)

	done := make(chan error, 1)
	safego.Go("scheduler.ReportScheduler.sendEmail", func() {
		done <- sendSTARTTLS(addr, s.smtp.host, s.smtp.username, s.smtp.password,
			s.smtp.from, to, msg.Bytes())
	})

	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}

// sendSTARTTLS は internal/smtpx への委譲。
//
// 元のコメントは「internal/notification/email_notifier.go の実装を写した」と
// 書いてあった —— **写しは揃わなくなる。** 実際 9 個に増えていた（#1027）。
// 安全側の既定は変えていない: 証明書は検証し、STARTTLS 失敗時に平文へは
// 落とさない（この経路は元からそうだった）。
func sendSTARTTLS(addr, host, username, password, from, to string, msg []byte) error {
	_ = addr // ホストとポートは Config から組み立てる
	port := ""
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		port = addr[i+1:]
	}
	return smtpx.Send(
		smtpx.Config{Host: host, Port: port, User: username, Pass: password},
		from, []string{to}, msg,
	)
}
