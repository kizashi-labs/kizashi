-- Migration 521: 期限と回数の付いた登録トークン
--
-- これまで端末の登録（Enroll）が受け付けるトークンは settings.enrollment_token の
-- 1 本だけだった。期限も回数の上限も無く、全テナントで共有で、取り込み口 9091 は
-- インターネットに開いている。**それを知る者は何台でも端末を登録でき、CA が署名した
-- 正規の証明書を受け取れた。** インストールのコマンドは引数でトークンを渡すので、
-- 端末のシェル履歴やダウンロードしたスクリプトに残る。
--
-- ここで足すのは、管理画面から 1 本ずつ発行するトークン:
--   - 平文は発行の応答で 1 回だけ返す。表には SHA-256 しか置かない
--   - 期限（expires_at）と使える回数（max_uses）を必ず持つ
--   - 失効（revoked_at）できる
--   - 発行・使用・失効はすべて audit_logs に行を残す（store が同じトランザクションで書く）
--
-- 使用の記録（agent_enrollment_token_uses）は (トークン, 公開鍵) で一意にする。
-- 署名した後で取り込み口が端末の行を書き損ねる・応答が届かない、ということがあり、
-- 端末は同じ鍵で登録をやり直す（agent の LoadOrCreateKey は鍵を保存して使い回す）。
-- その再試行で回数を数え直すと、1 回限りのトークンは自分自身の再試行で使い切られて
-- 端末が永久に登録できなくなる。同じ鍵の再試行は「同じ 1 回」として扱う。
--
-- 既存の settings.enrollment_token は残す（移行期間）。止めるのは
-- settings.enrollment_token_legacy_until に期限を書いたとき（store.VerifyEnrollmentToken）。
-- 証明書の更新（renew:）はこの表も旧トークンも見ないので、既にいる端末には影響しない。

CREATE TABLE IF NOT EXISTS agent_enrollment_tokens (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    token_sha256  TEXT        NOT NULL UNIQUE CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),
    label         TEXT        NOT NULL DEFAULT '',
    created_by    TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL,
    max_uses      INT         NOT NULL CHECK (max_uses >= 1),
    use_count     INT         NOT NULL DEFAULT 0 CHECK (use_count >= 0 AND use_count <= max_uses),
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    revoked_by    TEXT,
    CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_agent_enrollment_tokens_created
    ON agent_enrollment_tokens (created_at DESC);

CREATE TABLE IF NOT EXISTS agent_enrollment_token_uses (
    token_id       UUID        NOT NULL REFERENCES agent_enrollment_tokens(id) ON DELETE CASCADE,
    pubkey_sha256  TEXT        NOT NULL,
    agent_id       TEXT        NOT NULL,
    used_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (token_id, pubkey_sha256)
);
