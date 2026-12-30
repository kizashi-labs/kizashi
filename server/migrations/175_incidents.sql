-- ★ この `CREATE TABLE IF NOT EXISTS incidents` は、**実行されても何もしません**。
--
-- incidents は 010_suppressions_incidents.sql が素の `CREATE TABLE` で先に作ります。
-- 素のほうが必ず勝つので、ここの定義は no-op です —— migration は
-- 成功して schema_migrations に記録されますが、**列は 1 つも作られません**。
--
-- したがって、ここにしか書かれていない `agent_ids` / `alert_ids` / `correlation_rule_id` / `mitre_tactic` / `mitre_tech` は
-- **実在しません**。これらは 323 など後続の ALTER が足した分だけ実在します。
--
-- 経緯と一覧は docs/マイグレーションの二重定義.md。
-- 検査は server/internal/store/duplicate_table_definitions_test.go。
-- **SQL は変えていません**（適用済みの migration の中身を変えると、
-- 既存の DB と新しい DB で形が変わります）。
CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title TEXT NOT NULL,
    description TEXT,
    severity INTEGER DEFAULT 5,
    status TEXT DEFAULT 'open' CHECK (status IN ('open','investigating','resolved','closed')),
    alert_ids UUID[] DEFAULT '{}',
    agent_ids UUID[] DEFAULT '{}',
    mitre_tactic TEXT,
    mitre_tech TEXT,
    correlation_rule_id TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at DESC);
