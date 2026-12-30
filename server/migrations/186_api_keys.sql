-- Migration 186: API Keys table
--
-- ★★ **正は 048_api_keys.sql です。ここは後方互換のためだけに残しています。**
--
-- この表は 2 本の migration が `CREATE TABLE IF NOT EXISTS` で作ります。
-- どちらも「無ければ作る」なので、**先に成功した方が勝ちます**。番号順に
-- 全部流せば 048 が勝つので、ここは普通 no-op です。ところが 048 は
-- `users` への FK を持つため、**`users` が未作成の順序や 001 の失敗があると
-- 048 だけ落ち、ここが勝ちます**（実測 2026-10-19）。
--
-- 以前ここは 048 と**別の形**（`last_used` / `enabled` はあるが
-- `last_used_at` / `revoked` が無い）を作っていました。`internal/store/api_keys.go`
-- は 048 の綴りだけを読むので、ここが勝った DB では一覧・取得が 42703 で落ち、
-- 画面には 500 が出ていました。208 は 048→186 の向きしか列を足さないため、
-- **208 を通しても直りませんでした。**
--
-- そこで、**どちらが勝っても同じ形になるよう、ここを 048 と 186 両方の列を
-- 持つ superset に揃えました**（528 が既存の DB を同じ形へ収束させます）。
-- `users` への FK はここでは張りません —— それが 048 が落ちる原因そのもので、
-- ここが動くのは「048 が落ちた」ときだけだからです。FK は 528 が
-- `NOT VALID` で張ります。
--
-- **列を増やすときは 048 と 528 の両方にも足すこと。** 片方だけに足すと、
-- また「勝った方で形が違う」に戻ります。検査は
-- `internal/store/duplicate_table_definitions_test.go`。
CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    user_id UUID,
    role TEXT DEFAULT 'analyst',
    scopes TEXT[] NOT NULL DEFAULT ARRAY['read'],
    expires_at TIMESTAMPTZ,
    -- 048 の綴り（store が読む）と 186 の綴り（manager / rotator が読む）。
    -- 同じ状態の 2 つの綴りで、528 のトリガが同期させる。
    last_used TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    enabled BOOLEAN DEFAULT true,
    revoked BOOLEAN NOT NULL DEFAULT false,
    disabled_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(key_prefix);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);
