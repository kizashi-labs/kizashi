-- Migration 497: 通知チャンネルにテナントを持たせる（台帳 P1-4 残 2）
--
-- notification_channels にはテナント列が無く、通知の送信（notification.Dispatcher）は
-- 有効なチャンネル全部へ全テナントのアラートを送っていた。テナントの admin が
-- Slack を 1 つ登録すれば、**他社のアラート（件名・ホスト名・ルール名）を受け取れた**。
-- 一覧・更新・削除も全テナントのチャンネルに届いた（webhook URL や SMTP の設定）。
--
-- 既存の行は、どのテナントのものかを示す手掛かりが無いので既定テナントへ。
-- 送信はアラートのテナント（端末のテナント）と一致するチャンネルにだけ行う。

ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE notification_channels
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_notification_channels_tenant ON notification_channels (tenant_id);
