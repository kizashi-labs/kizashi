-- Migration 507: プロセス実行ブロック規則・FIM 規則・保守時間枠にテナントを持たせる（台帳 P1-4 残 3）
--
-- process_block_rules / fim_rules / maintenance_windows にはテナント列が無かった:
--   - プロセス実行ブロック規則は、scope='all' のものが**全テナントの端末**に配られていた
--     （/api/v1/process-rules/agent/:id は端末の所属を見ずに全規則を返す）。テナントの
--     admin が他社の端末のプロセスを止める規則を書けた
--   - FIM 規則・保守時間枠の一覧・書き換え・削除が全テナントの行に届いた
--
-- 既存の行は、保守時間枠は作成者のテナント、ほかと分からない行は既定テナントへ。

ALTER TABLE process_block_rules ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE fim_rules           ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE maintenance_windows ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE maintenance_windows m
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE m.tenant_id IS NULL AND m.created_by = u.id AND u.tenant_id IS NOT NULL;

UPDATE process_block_rules SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE fim_rules SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE maintenance_windows SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_process_block_rules_tenant ON process_block_rules (tenant_id);
CREATE INDEX IF NOT EXISTS idx_fim_rules_tenant           ON fim_rules (tenant_id);
CREATE INDEX IF NOT EXISTS idx_maintenance_windows_tenant ON maintenance_windows (tenant_id);
