-- Migration 508: 端末の設定プロファイル・自動対応規則にテナントを持たせる（台帳 P1-4 残 3）
--
-- agent_config_profiles / auto_response_rules にはテナント列が無かった:
--   - 「全端末へ配布」（/admin/agent-profiles/:id/push-all）は、OS の合う**全テナントの
--     端末**へ設定（監視の有効・無効、除外プロセス、収集間隔）を NATS で送っていた。
--     個別の配布も他社の端末 ID を受け付けた。テナントの admin が他社の端末の監視を
--     止める設定を配れた。「既定」の付け外しも全テナントにまたがっていた
--   - 自動対応規則の一覧・書き換え・削除・実行履歴が全テナントの行に届いた
--
-- 既存の行は既定テナントへ（どちらにも作成者の列が無い）。

ALTER TABLE agent_config_profiles ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE auto_response_rules   ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE agent_config_profiles SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE auto_response_rules SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_agent_config_profiles_tenant ON agent_config_profiles (tenant_id);
CREATE INDEX IF NOT EXISTS idx_auto_response_rules_tenant   ON auto_response_rules (tenant_id);
