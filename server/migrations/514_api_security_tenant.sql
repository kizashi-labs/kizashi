-- Migration 514: API セキュリティ（api_endpoints / api_vulnerabilities / api_scan_jobs /
-- api_security_events）にテナントを持たせる（台帳 P1-4 残 6）
--
-- 4 表ともテナント列が無かった。/admin/api-security は admin なら全テナントの
-- API 一覧（サービス名・パス・認証方式・公開か）、脆弱性（説明と直し方）、
-- スキャン履歴（対象 URL）、API のセキュリティイベント（送信元 IP）を読め、
-- 他社の API を書き換え・削除し、他社の脆弱性を「対応済み」にできた。
-- スキャン結果の取り込みは対象 URL だけで既存の API を引いていたので、他社と同じ
-- URL をスキャンすると他社の API に脆弱性が積まれた。
--
-- 脆弱性とイベントは API から、残りは既定テナントへ寄せる。

ALTER TABLE api_endpoints       ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE api_vulnerabilities ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE api_scan_jobs       ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE api_security_events ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE api_endpoints SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE api_scan_jobs SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

UPDATE api_vulnerabilities v SET tenant_id = e.tenant_id
  FROM api_endpoints e
 WHERE v.endpoint_id = e.id AND v.tenant_id IS NULL;
UPDATE api_security_events ev SET tenant_id = e.tenant_id
  FROM api_endpoints e
 WHERE ev.endpoint_id = e.id AND ev.tenant_id IS NULL;
-- API を辿れないイベントは、紐付くアラートのテナントへ。それも無ければ既定テナント。
UPDATE api_security_events ev SET tenant_id = a.tenant_id
  FROM alerts a
 WHERE ev.alert_id = a.id AND ev.tenant_id IS NULL AND a.tenant_id IS NOT NULL;
UPDATE api_vulnerabilities SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE api_security_events SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_api_endpoints_tenant       ON api_endpoints (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_api_vulnerabilities_tenant ON api_vulnerabilities (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_api_scan_jobs_tenant       ON api_scan_jobs (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_api_security_events_tenant ON api_security_events (tenant_id, created_at DESC);
