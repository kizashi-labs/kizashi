-- 内部脅威の調査案件とイベントにテナントを持たせる
--
-- 214 で作ったまま、insider_threat_investigations / insider_threat_events には
-- テナント列が無かった。/insider-threat/* はログインしていれば誰でも呼べるので:
--
--   - 他テナントの調査案件（対象者・調査担当・メモ・リスク指標）が一覧に並び、
--     どのテナントで作った案件も全テナントの「未完了の案件」に数えられた
--   - イベントの一覧も全テナント分だった（書き手は無く、検証環境では 0 行）
--
-- 既存行には辿る手掛かりが無い（subject_user / investigator は自由記述）ので
-- 既定テナントへ（496 と同じ扱い。検証環境ではどちらも 0 行）。そのうえで
-- NOT NULL にする —— 書き手が tenant_id を入れ忘れたとき、23502 ではっきり
-- 落ちる方を選ぶ（529・530 と同じ）。

ALTER TABLE insider_threat_investigations ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE insider_threat_events         ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE insider_threat_investigations
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

UPDATE insider_threat_events
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE insider_threat_investigations ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE insider_threat_events         ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_insider_threat_investigations_tenant
    ON insider_threat_investigations (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_insider_threat_events_tenant
    ON insider_threat_events (tenant_id, timestamp DESC);

-- ueba_anomalies は列を足さず端末（agent_id）の持ち主で絞るようになったが、
-- agent_id に索引が無かった。利用者ごとの読み出し（詳細・行動・ヒートマップ）は
-- この索引で端末ごとに引ける（60 万行・2 テナントの手元で十数 ms）。
--
-- **これで直らないもの:** `ORDER BY created_at DESC LIMIT 50` の一覧は、行の
-- 無いテナントでも created_at の索引を最後まで逆に辿る（同じ手元で 0.4 秒。
-- `= ANY(ARRAY(...))` に書き換えても計画は変わらなかった）。検証環境の 13,022 行
-- では数 ms で、保持は 90 日（data_retention_cleaner）。
CREATE INDEX IF NOT EXISTS idx_ueba_anomalies_agent_created
    ON ueba_anomalies (agent_id, created_at DESC);
