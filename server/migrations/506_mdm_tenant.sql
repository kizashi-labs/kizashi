-- Migration 506: MDM のプロファイル・アプリ・登録トークンにテナントを持たせる（台帳 P1-4 残 2）
--
-- mdm_profiles / mdm_apps / mdm_enrollment_tokens にはテナント列が無く、
-- /admin/mdm/* は全テナントの行を返していた:
--   - プロファイルの payload（Wi-Fi・VPN・メールの資格情報）が他社に見え、書き換え・削除できた
--   - 割り当て（/assign）は device_ids を確かめず、他社の端末へ install_profile /
--     install_app のコマンドを積めた
--   - アプリは (platform, bundle_id) が全体で一意で、同じ bundle_id を登録すると
--     他社のアプリの行を上書きした
--   - 登録トークンの一覧に全テナントのトークン値が並んだ
--
-- 既存の行は作成者（created_by）のテナントへ。分からなければ既定テナントへ。
-- mdm_apps には created_by が無いので既定テナントへ。

ALTER TABLE mdm_profiles          ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE mdm_apps              ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE mdm_enrollment_tokens ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE mdm_profiles p
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE p.tenant_id IS NULL AND p.created_by = u.id AND u.tenant_id IS NOT NULL;

UPDATE mdm_enrollment_tokens t
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE t.tenant_id IS NULL AND t.created_by = u.id AND u.tenant_id IS NOT NULL;

UPDATE mdm_profiles SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE mdm_apps SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE mdm_enrollment_tokens SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_mdm_profiles_tenant          ON mdm_profiles (tenant_id);
CREATE INDEX IF NOT EXISTS idx_mdm_enrollment_tokens_tenant ON mdm_enrollment_tokens (tenant_id);

-- アプリの一意性はテナントの中で。全体で一意だと、登録（upsert）が他社の行を上書きする。
DROP INDEX IF EXISTS ux_mdm_apps_bundle;
CREATE UNIQUE INDEX IF NOT EXISTS ux_mdm_apps_tenant_bundle ON mdm_apps (tenant_id, platform, bundle_id);
