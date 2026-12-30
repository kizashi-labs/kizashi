-- 523: 失効したトークンを、利用者の行に縛らずに持つ表
--
-- ★**環境変数の管理者のログアウトが、一度も保存されていませんでした。**
--
-- 失効は `user_sessions` に書いていた（#1182）。ところが
--
--     user_id UUID NOT NULL REFERENCES users(id)
--
-- なので、`users` に行の無いアカウントの失効は構造上書けない。
-- `ADMIN_PASSWORD` で入る管理者（`auth_handler.go` の env フォールバック）は
-- `UserID = "admin"` で、uuid ですらない。**compose の既定のログインがこの
-- アカウント**なので、多くの配備で主な管理者のログアウトが再起動で
-- 取り消され、他の replica にも届かない。
--
-- もう 1 つ、`Revoke` は login 行が無いとき `user_sessions` に**新しい行を
-- INSERT していた**。`identity_risk_store.go` はこの表の行を「認証が通った
-- ログイン」として数えるので、ログアウトするたびにログイン履歴が 1 件増え、
-- 識別リスクの採点が膨らんでいた。
--
-- 失効は「このトークンはもう通さない」という事実で、誰のトークンかとは
-- 独立している。jti だけで持つ。
--
-- テナント列は持たない。jti は発行時に一意で、失効の判定はテナントを
-- 問わない（`scheduler_leases` と同じ、システムの表）。権限は既定権限
-- （ALTER DEFAULT PRIVILEGES）で edr_app に付く。
CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti        TEXT        PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 定期の読み直し（`expires_at > NOW()`）と、期限切れ行の掃除の両方が使う。
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires_at
    ON revoked_tokens (expires_at);

COMMENT ON TABLE revoked_tokens IS
    '失効したトークン (jti)。利用者の行に縛らない（env の管理者も失効できるように）';
