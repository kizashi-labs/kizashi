-- Migration 510: SOC チケット（soc_tickets）にテナントを持たせる（台帳 P1-4 残 6）
--
-- soc_tickets にはテナント列が無く、/soc/tickets の一覧・取得（コメント込み）・更新・
-- クローズ・コメント追加・統計が全テナントの行に届いていた。アラートから作る経路も
-- 他テナントのアラートの題名と説明を読んでチケットにできた。
--
-- 既存の行は、紐付くアラート → インシデント → 作成者の順にテナントを引き、どれも
-- 分からなければ既定テナントへ。

ALTER TABLE soc_tickets ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE soc_tickets t SET tenant_id = a.tenant_id
  FROM alerts a
 WHERE t.tenant_id IS NULL AND t.alert_id = a.id AND a.tenant_id IS NOT NULL;

UPDATE soc_tickets t SET tenant_id = i.tenant_id
  FROM incidents i
 WHERE t.tenant_id IS NULL AND t.incident_id = i.id AND i.tenant_id IS NOT NULL;

UPDATE soc_tickets t SET tenant_id = u.tenant_id
  FROM users u
 WHERE t.tenant_id IS NULL AND t.created_by = u.id AND u.tenant_id IS NOT NULL;

UPDATE soc_tickets SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_soc_tickets_tenant ON soc_tickets (tenant_id);
