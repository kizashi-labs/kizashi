-- 定期送信の報告（scheduled_reports）をテナントのものにする。
--
-- 予定にテナント列が無く、/admin/reports/schedules の一覧・変更・削除・有効化は
-- どのテナントの管理者からでも全社の予定に届いていた（他社の予定の宛先メール
-- アドレスまで一覧に出ていた）。送られる報告（reports/generator.go）も全社の
-- アラート・ホスト名・インシデントを集計していた。
--
-- 既存の予定は誰が作ったか分からない。運用者（既定テナント）のものとする
-- （migration 508 の agent_config_profiles と同じ扱い）。以後は作成時に作った
-- 人のテナントが入り、報告はそのテナントの行だけで作られる。
ALTER TABLE scheduled_reports ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE scheduled_reports SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_scheduled_reports_tenant ON scheduled_reports (tenant_id);
