-- Migration 500: SIEM 転送先（siem_targets）にテナントを持たせる（台帳 P1-4 残 2）
--
-- siem_targets にはテナント列が無く、siem.Forwarder は保存されたアラートを有効な
-- 転送先**全部**へ送っていた（api の alert.created ブリッジと server-detect の Engine）。
-- テナントの admin が SIEM を 1 つ登録すれば他社のアラート（ホスト名・ルール・MITRE・
-- AI の要約）を自分の SIEM に流せた。/siem/targets の一覧・更新・削除・テスト送信も
-- 全テナントの転送先（ホストと HEC トークン）に届いた。
--
-- 既存の行は手掛かりが無いので既定テナントへ。

ALTER TABLE siem_targets ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE siem_targets
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_siem_targets_tenant ON siem_targets (tenant_id);
