-- Migration 511: オンコール連携（oncall_integrations）にテナントを持たせる（台帳 P1-4 残 6）
--
-- oncall_integrations にはテナント列が無く、/admin/oncall の一覧・取得・更新・削除・
-- 有効切替・テスト送信・送信履歴が全テナントの行に届いていた。/oncall/trigger は
-- ログインしていれば誰でも呼べ、全テナントの PagerDuty / OpsGenie / VictorOps に
-- 呼び出しを飛ばせた。
--
-- 連携先には作成者が残っていないので、既存の行は既定テナントへ寄せる。
-- oncall_events は連携先にぶら下がる履歴なので列を足さず、連携先のテナントで絞る。

ALTER TABLE oncall_integrations ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE oncall_integrations SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_oncall_integrations_tenant ON oncall_integrations (tenant_id);
