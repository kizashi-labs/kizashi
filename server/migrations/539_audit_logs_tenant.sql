-- 監査ログに、行のテナントを書き込み時に持たせる。
--
-- audit_logs にはテナント列が無く、読み手（/audit・/audit-logs/export・/timeline・
-- 署名付き書き出し・ログ分析の件数）は操作した利用者を users と JOIN して
-- テナントを辿っていた。users にも RLS があるので、RLS を有効にした接続（edr_app）
-- では運用者のテナントから他テナントの利用者が見えず、他社の操作が「利用者を
-- 辿れない行」として運用者に出ていた（台帳 P1-4 の残）。判定が RLS に左右されない
-- よう、書き込み時に列へ入れ、読み手は列だけで判定する。
--
-- 既存行は操作した利用者のテナントへ寄せる（このマイグレーションは所有者の接続で
-- 走るので RLS に左右されない）。利用者を辿れない行（失敗したログイン・システムの
-- 操作・削除された利用者）は NULL のまま —— どのテナントのものか分からないので、
-- これまでどおりプラットフォーム運用者にだけ見せる。
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE audit_logs a
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE a.tenant_id IS NULL
   AND u.id::text = a.user_id;

CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant ON audit_logs (tenant_id, timestamp DESC);
