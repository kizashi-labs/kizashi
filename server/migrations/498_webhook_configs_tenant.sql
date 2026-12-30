-- Migration 498: Webhook（webhook_configs）にテナントを持たせる（台帳 P1-4 残 2）
--
-- webhook_configs にはテナント列が無く、EventForwarder は NATS の alerts.new /
-- agent.* / incident.* を、件名が合う有効な Webhook **全部**へ送っていた。
-- テナントの admin が Webhook を 1 つ登録すれば、他社のアラート・端末の出入り・
-- インシデントを受け取れた。/admin/webhooks の一覧・更新・削除・テスト・配信履歴も
-- 全テナントの Webhook（URL と署名の secret）に届いた。
--
-- 既存の行は手掛かりが無いので既定テナントへ。送信はイベントのテナント
-- （payload の tenant_id → 端末 → アラート／インシデント）と一致する Webhook にだけ。

ALTER TABLE webhook_configs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE webhook_configs
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_webhook_configs_tenant ON webhook_configs (tenant_id);
