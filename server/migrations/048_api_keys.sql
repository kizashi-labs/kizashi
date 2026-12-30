-- Migration 048: API Keys table
--
-- ★ **この表の正はここです。** ただし `186_api_keys.sql` も
-- `CREATE TABLE IF NOT EXISTS api_keys` を持っており、**先に成功した方が
-- 勝ちます**。番号順に全部流せばここが勝ちますが、この定義は `users` への
-- FK を持つため、**`users` が未作成の順序や 001 の失敗があるとここだけ落ち、
-- 186 が勝ちます**（実測 2026-10-19）。
--
-- そのため 186 は**ここと同じ列**（FK 以外）を持たせてあります。
-- **列を増やすときは 186 と 528 の両方にも足すこと。** 片方だけに足すと、
-- 「勝った方で形が違う」に戻ります。検査は
-- `internal/store/duplicate_table_definitions_test.go`。
--
-- `last_used_at`/`revoked` は store (`internal/store/api_keys.go`) の綴り、
-- `last_used`/`enabled`/`role` は manager (`internal/apikeys/manager.go`) と
-- rotator の綴りです。**同じ状態の 2 つの綴り**で、528 のトリガが同期させます。
CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,  -- first 8 chars of raw key for display (e.g. "edr_live")
    key_hash TEXT NOT NULL UNIQUE,  -- SHA-256 hash of full key
    role TEXT DEFAULT 'analyst',
    scopes TEXT[] NOT NULL DEFAULT ARRAY['read'],
    -- scopes: 'read', 'write', 'admin'
    last_used_at TIMESTAMPTZ,
    last_used TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,  -- NULL = no expiry
    revoked BOOL NOT NULL DEFAULT false,
    enabled BOOLEAN DEFAULT true,
    disabled_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON api_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys(key_hash);
