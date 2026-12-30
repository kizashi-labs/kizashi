-- レポートの定期配信（report_schedules、/api/v1/reports/schedules）をテナントのものにする。
--
-- 予定にテナント列が無く、一覧・変更・削除・有効化はどのテナントの利用者からでも
-- 全社の予定に届いていた（他社の予定の宛先メールアドレスまで一覧に出ていた）。
-- 送られる報告（scheduler/report_scheduler.go）も全社のアラート・端末・インシデントを
-- 集計していた。画面からの作成は形の食い違いで毎回 400 だったので表に出ていなかったが、
-- それを直すと誰でも他社の集計を任意の宛先へ送らせられるようになる。
--
-- 既存の予定は誰が作ったか分からないので、運用者（既定テナント）のものとする
-- （migration 542 の scheduled_reports と同じ扱い）。
ALTER TABLE report_schedules ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE report_schedules SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_report_schedules_tenant ON report_schedules (tenant_id);
