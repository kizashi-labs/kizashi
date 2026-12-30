-- Migration 537: セキュリティ指標の推移（security_metrics_history）にテナントを持たせる（台帳 P1-4 残 6）
--
-- テナント列が無く、毎時の集計（SecurityMetricsCollector）は**全テナントの合計**
-- （端末数・オンライン端末・未解決アラート・直近 24 時間のアラート・重大アラート・
-- 未解決インシデント）を 1 行ずつ書いていた。/admin/security-metrics はそれを
-- 絞らずに返すので、どのテナントの admin にも他社を含む全体の数字が見えた。
-- 手で記録する口（POST）も全テナントの推移に混ざった。
--
-- 既存の行は全テナントの合計で、どのテナントのものでもない。テナントが 1 つしか
-- ない配備（既定）では合計 = そのテナントの値なので既定テナントへ寄せ、複数の
-- 配備では NULL のまま残す（誰の画面にも出ない。次の集計からテナントごとに入る）。

ALTER TABLE security_metrics_history ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE security_metrics_history SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND (SELECT COUNT(*) FROM tenants) = 1
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

CREATE INDEX IF NOT EXISTS idx_security_metrics_history_tenant
    ON security_metrics_history (tenant_id, metric_name, recorded_at DESC);
