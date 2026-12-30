-- ★ この `CREATE TABLE IF NOT EXISTS suppression_rules` は、**実行されても何もしません**。
--
-- suppression_rules は 010_suppressions_incidents.sql が素の `CREATE TABLE` で先に作ります。
-- 素のほうが必ず勝つので、ここの定義は no-op です —— migration は
-- 成功して schema_migrations に記録されますが、**列は 1 つも作られません**。
--
-- したがって、ここにしか書かれていない `enabled` / `duration_seconds` / `hit_count` は
-- **実在しません**。この 3 列は後続の ALTER が足したので実在します。
-- 有効フラグは `is_active`（010）と `enabled`（ここ）の 2 つ在り、
-- store は書き込みのたびに両方へ同じ値を入れています。
--
-- 経緯と一覧は docs/マイグレーションの二重定義.md。
-- 検査は server/internal/store/duplicate_table_definitions_test.go。
-- **SQL は変えていません**（適用済みの migration の中身を変えると、
-- 既存の DB と新しい DB で形が変わります）。
-- Migration 180: Alert suppression rules engine tables
CREATE TABLE IF NOT EXISTS suppression_rules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    description TEXT,
    enabled BOOLEAN DEFAULT true,
    conditions JSONB NOT NULL DEFAULT '[]',
    duration_seconds INTEGER DEFAULT 0,
    expires_at TIMESTAMPTZ,
    hit_count BIGINT DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);
-- 010 created suppression_rules with is_active (not enabled); add before indexing
ALTER TABLE suppression_rules ADD COLUMN IF NOT EXISTS enabled BOOLEAN DEFAULT true;

CREATE INDEX IF NOT EXISTS idx_suppression_rules_enabled ON suppression_rules(enabled);
