-- 組織全体のコンプライアンススコア履歴をテナントごとにする。
--
-- scheduler/compliance_scorer.go はアラート・端末・監査ログを全テナントまとめて
-- 数え、テナントを持たない 1 行を書いていた。レポートのプレビュー
-- （report_template_handler の compliance_status）はそれを読んでいたので、どの
-- テナントにも他社を含む全社のスコアが出ていた（#1718 で運用者にだけ見せる形に
-- 一時的に絞った）。集計がテナントごとに数えて書くようにしたので、列を足す。
--
-- 既存行は全社の集計なので、どのテナントにも寄せない（NULL のまま。30 日で消える）。
ALTER TABLE compliance_score_history ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

CREATE INDEX IF NOT EXISTS idx_compliance_score_history_tenant
    ON compliance_score_history (tenant_id, framework, calculated_at DESC);
