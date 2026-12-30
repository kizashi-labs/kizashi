-- レポートテンプレートにテナント列を足す。
--
-- report_templates にはテナント列が無く、/report-templates の一覧・取得・更新・削除が
-- 全テナントのテンプレートに届いていた（他社のテンプレートを書き換え・削除できた）。
-- プレビューの中身もテナントを見ずに作られ、どのテナントにも全社の件数と、他社の
-- アラート・インシデントの題名が出ていた（後者は handler 側で直す）。
--
-- 既存行:
--   作った利用者が分かる行   → その利用者のテナント
--   作った利用者が消えた行   → 既定テナント（運用者のテナント。他社には見せない）
--   作った利用者が無い行     → NULL のまま。migration 076 が入れた組み込みの
--                              テンプレートで、どのテナントからも読めるが変えられない
ALTER TABLE report_templates ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE report_templates r
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE r.tenant_id IS NULL
   AND r.created_by = u.id;

UPDATE report_templates
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND created_by IS NOT NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_report_templates_tenant ON report_templates (tenant_id, created_at DESC);
