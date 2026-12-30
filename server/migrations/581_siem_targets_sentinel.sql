-- Migration 581: SIEM 転送先に Microsoft Sentinel（Logs Ingestion API）を足す
--
-- これまで転送できたのは syslog（CEF/LEEF）・Splunk HEC・Elastic だけで、
-- Sentinel の画面は「未提供」だった（#2261）。Sentinel へは Azure Monitor の
-- Logs Ingestion API（DCE + DCR）で送る。以前の HTTP Data Collector API
-- （ワークスペース ID と共有キー）は Microsoft が廃止を予告しているので使わない。
--
-- 既存の列の使い方:
--   host   データ収集エンドポイント（DCE）の取り込み用 URL
--   token  アプリ登録（サービス プリンシパル）のクライアント シークレット
-- 足す列:
--   azure_tenant_id   Entra ID のテナント ID
--   azure_client_id   アプリ登録のクライアント ID
--   dcr_immutable_id  データ収集ルール（DCR）の不変 ID（dcr-…）
--   stream_name       DCR の入力ストリーム名（Custom-… / Microsoft-…）

ALTER TABLE siem_targets DROP CONSTRAINT IF EXISTS siem_targets_type_check;
ALTER TABLE siem_targets ADD CONSTRAINT siem_targets_type_check
    CHECK (type IN ('syslog_cef', 'splunk_hec', 'elastic_ecs', 'syslog_leef', 'sentinel_logs'));

ALTER TABLE siem_targets ADD COLUMN IF NOT EXISTS azure_tenant_id  TEXT NOT NULL DEFAULT '';
ALTER TABLE siem_targets ADD COLUMN IF NOT EXISTS azure_client_id  TEXT NOT NULL DEFAULT '';
ALTER TABLE siem_targets ADD COLUMN IF NOT EXISTS dcr_immutable_id TEXT NOT NULL DEFAULT '';
ALTER TABLE siem_targets ADD COLUMN IF NOT EXISTS stream_name      TEXT NOT NULL DEFAULT '';
