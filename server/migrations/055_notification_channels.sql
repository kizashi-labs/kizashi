-- ★ この `CREATE TABLE IF NOT EXISTS notification_channels` は、**実行されても何もしません**。
--
-- notification_channels は 001_init_schema.sql が素の `CREATE TABLE` で先に作ります。
-- 素のほうが必ず勝つので、ここの定義は no-op です —— migration は
-- 成功して schema_migrations に記録されますが、**列は 1 つも作られません**。
--
-- したがって、ここにしか書かれていない `enabled` / `updated_at` は
-- **実在しません**。この 2 列は後続の ALTER が足したので実在します。この CREATE が作ったのではありません。
--
-- 経緯と一覧は docs/マイグレーションの二重定義.md。
-- 検査は server/internal/store/duplicate_table_definitions_test.go。
-- **SQL は変えていません**（適用済みの migration の中身を変えると、
-- 既存の DB と新しい DB で形が変わります）。
-- 055_notification_channels.sql
CREATE TABLE IF NOT EXISTS notification_channels (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL,
    type        TEXT NOT NULL CHECK (type IN ('webhook_slack','webhook_teams','webhook_generic','email')),
    config      JSONB NOT NULL DEFAULT '{}',
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notification_channels_enabled ON notification_channels(enabled);
