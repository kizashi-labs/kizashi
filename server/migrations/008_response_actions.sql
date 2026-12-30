-- ★ この `CREATE TABLE IF NOT EXISTS response_actions` は、**実行されても何もしません**。
--
-- response_actions は 001_init_schema.sql が素の `CREATE TABLE` で先に作ります。
-- 素のほうが必ず勝つので、ここの定義は no-op です —— migration は
-- 成功して schema_migrations に記録されますが、**列は 1 つも作られません**。
--
-- したがって、ここにしか書かれていない `status` / `triggered_by` / `triggered_at` / `completed_at` / `error` は
-- **実在しません**。実体の綴りは `status_text`（200・382 が追加）/ `executed_by` / `executed_at` / `error_msg` です。
-- このファイル自身が下で `executed_at` に索引を張っており、書いた時点で
-- 実体と食い違っていたことが分かります。
--
-- 経緯と一覧は docs/マイグレーションの二重定義.md。
-- 検査は server/internal/store/duplicate_table_definitions_test.go。
-- **SQL は変えていません**（適用済みの migration の中身を変えると、
-- 既存の DB と新しい DB で形が変わります）。
-- Response actions log: records every agent action (isolate, unisolate, scan, kill_process, quarantine)
CREATE TABLE IF NOT EXISTS response_actions (
    id           TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    agent_id     TEXT NOT NULL,
    action_type  TEXT NOT NULL,          -- isolate | unisolate | scan | kill_process | quarantine
    status       TEXT NOT NULL DEFAULT 'success',  -- success | failed | pending
    triggered_by TEXT,                   -- user_id
    triggered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    error        TEXT,
    details      JSONB
);

CREATE INDEX IF NOT EXISTS idx_response_actions_agent_id ON response_actions(agent_id);
CREATE INDEX IF NOT EXISTS idx_response_actions_executed_at ON response_actions(executed_at DESC);
