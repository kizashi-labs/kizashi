-- Migration 536: 指標の記録（security_metrics / metric_aggregates）にテナントを持たせる（台帳 P1-4 残 6）
--
-- 両表にテナント列が無かった。`POST /metrics` で記録した値は全テナントの
-- `/metrics/query`・`/metrics/latest`・`/metrics/names` に並び、ログインしていれば
-- 誰でも他社が記録した指標の名前と値を読めた（自分の値を他社の画面に混ぜることもできた）。
-- 集計表は (metric_name, period, period_start) が表全体で一意で、テナントごとに持てなかった。
--
-- 作成者が残っていないので、既存の行は既定テナントへ寄せる。

ALTER TABLE security_metrics  ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE metric_aggregates ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE security_metrics SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE metric_aggregates SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

ALTER TABLE metric_aggregates DROP CONSTRAINT IF EXISTS metric_aggregates_metric_name_period_period_start_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_metric_aggregates_tenant_period
    ON metric_aggregates (tenant_id, metric_name, period, period_start);

CREATE INDEX IF NOT EXISTS idx_security_metrics_tenant_name ON security_metrics (tenant_id, metric_name, recorded_at DESC);
