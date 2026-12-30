package scheduler

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

const reportTestTenant = "00000000-0000-0000-0000-000000000001"

// 届けられなかった回は「前回送信」を進めない。次回の日時は進める。
func TestAnUndeliveredReportIsNotMarkedAsSent(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	db, err := store.Connect(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(db.Close)
	sched := store.NewReportScheduleStore(db)
	for _, tc := range []struct {
		name string
		smtp smtpCfg
	}{
		{"SMTP が未設定", smtpCfg{}},
		{"SMTP に繋がらない", smtpCfg{host: "127.0.0.1", port: 1, from: "edr@example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var id string
			if err := pool.QueryRow(ctx, `INSERT INTO report_schedules
				(name, report_type, frequency, hour, recipients, is_active, next_run_at, tenant_id)
				VALUES ('undelivered-gate', 'agent_status', 'daily', 8, ARRAY['soc@example.com'], TRUE,
				        NOW() - INTERVAL '1 minute', $1::uuid) RETURNING id::text`, reportTestTenant).Scan(&id); err != nil {
				t.Fatalf("seed: %v", err)
			}
			t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM report_schedules WHERE id=$1`, id) })

			s := &ReportScheduler{scheduleStore: sched, pool: pool, smtp: tc.smtp}
			s.processDue(ctx)

			var last *time.Time
			var next time.Time
			if err := pool.QueryRow(ctx, `SELECT last_run_at, next_run_at FROM report_schedules WHERE id=$1`, id).Scan(&last, &next); err != nil {
				t.Fatal(err)
			}
			if last != nil {
				t.Errorf("last_run_at = %v。1 通も届いていないのに、送ったことになっています", last)
			}
			if !next.After(time.Now()) {
				t.Errorf("next_run_at = %v。進んでいないので、すぐにまた実行されます", next)
			}

			if err := sched.MarkRun(ctx, id, next, true); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRow(ctx, `SELECT last_run_at FROM report_schedules WHERE id=$1`, id).Scan(&last); err != nil {
				t.Fatal(err)
			}
			if last == nil {
				t.Error("届いた回の last_run_at が記録されていません")
			}
		})
	}
}

// 画面で選べる 5 種類が、アラートのある状態で作れること。作れない種別は失敗にする。
func TestEveryReportTypeCanBeBuiltWithAlerts(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	const title = "report-build-probe"
	if _, err := pool.Exec(ctx, `INSERT INTO alerts (title, description, severity, status, source, tenant_id)
		VALUES ($1, 'probe', 4, 'open', 'test', $2::uuid)`, title, reportTestTenant); err != nil {
		t.Fatalf("seed: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE title=$1`, title) })

	s := &ReportScheduler{pool: pool}
	build := func(typ string) (string, error) {
		return s.generateReport(ctx, &store.ReportSchedule{ID: "p", Name: "p", ReportType: typ, Frequency: "daily", TenantID: reportTestTenant})
	}
	for _, typ := range []string{"alert_summary", "daily_summary", "threat_report", "agent_status", "compliance"} {
		if _, err := build(typ); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	if _, err := build("no_such_report"); err == nil {
		t.Error("作れない種別が、中身の無いレポートとして送られます")
	}
}

// アラートの題名は端末から来る。メールの HTML として解釈させない。
func TestReportMailEscapesItsText(t *testing.T) {
	got := buildReportEmail(&store.ReportSchedule{Name: "<b>n</b>", ReportType: "daily_summary"}, `<a href="https://evil.example">x</a>`)
	if strings.Contains(got, "<b>n</b>") || strings.Contains(got, "<a href=\"https://evil.example\"") {
		t.Error("名前か本文が、そのまま HTML になっています")
	}
}
