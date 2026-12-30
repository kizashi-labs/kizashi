-- Migration 499: Webhook 送信先（webhook_targets）にテナントを持たせる（台帳 P1-4 残 2）
--
-- webhook_targets にはテナント列が無く、WebhookNotifier は NATS の alerts.> と
-- agent.events.>.offline を、件名が合う有効な送信先**全部**へ送っていた。テナントの
-- admin が送信先を 1 つ登録すれば他社のアラートと端末のオフラインを受け取れた。
-- /webhooks の一覧・更新・削除・切り替え・テスト・配信履歴・再送ポリシー・イベント種別も
-- 全テナントの送信先（URL と署名の secret）に届いた。
--
-- 既存の行は手掛かりが無いので既定テナントへ。

ALTER TABLE webhook_targets ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE webhook_targets
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_webhook_targets_tenant ON webhook_targets (tenant_id);
