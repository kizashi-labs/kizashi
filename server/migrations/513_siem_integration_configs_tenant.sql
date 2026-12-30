-- Migration 513: SIEM 転送設定（siem_configs）と連携設定（integration_configs）にテナントを持たせる（台帳 P1-4 残 6）
--
-- どちらの表にもテナント列が無かった。
--
-- siem_configs: /admin/siem/configs の一覧が全テナントの転送先を API キー込みで
-- 返し、テナントの admin が他社の転送先を書き換え・削除・テスト送信できた。
-- 設定は siem.Connector が全テナント分を記憶に持っており、そこでも持ち主を
-- 見ていなかった。
--
-- integration_configs: Jira / ServiceNow / Slack / Teams などの接続情報（トークン・
-- webhook URL）が integ_type で表全体に 1 行しか持てず、/admin/integrations/:type/config
-- は他社が保存した設定をそのまま読み、上書きできた。保存した瞬間に他社の連携が
-- 自分の宛先に切り替わる。
--
-- 作成者が残っていないので、既存の行は既定テナントへ寄せる。integration_configs の
-- 一意性は (tenant_id, integ_type) に変える。

ALTER TABLE siem_configs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE integration_configs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE siem_configs SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE integration_configs SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

ALTER TABLE integration_configs DROP CONSTRAINT IF EXISTS integration_configs_integ_type_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_integration_configs_tenant_type
    ON integration_configs (tenant_id, integ_type);

CREATE INDEX IF NOT EXISTS idx_siem_configs_tenant ON siem_configs (tenant_id);
