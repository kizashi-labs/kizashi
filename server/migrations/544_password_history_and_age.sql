-- パスワードの履歴と、変えた日時を残す。
--
-- 管理画面のパスワードポリシー（password_policies）は「直近 N 回は再利用不可」と
-- 「N 日で期限切れ」を保存できたが、**どちらも強制されていなかった**。過去の
-- パスワードを残す表も、変えた日時の列も無かったため。
--
-- ★書き込みは**トリガで**残す。password_hash を書く経路は handlers の 8 口の
-- ほかに、課金（新規登録の確定）・初期管理者・試験用の種まきがある。Go の側で
-- 1 つずつ足すと、次に増えた経路が黙って抜ける。

ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;

-- 既存の利用者は**いまから**数える。作成日などで埋めると、配備した瞬間に
-- 期限（既定 90 日）を過ぎた利用者が一斉に変更を求められる。
UPDATE users SET password_changed_at = NOW()
 WHERE password_changed_at IS NULL AND COALESCE(password_hash, '') <> '';

CREATE TABLE IF NOT EXISTS password_history (
    id            BIGSERIAL PRIMARY KEY,
    user_id       UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT        NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_password_history_user ON password_history (user_id, created_at DESC);

-- 既存の利用者の今のパスワードを、履歴の最初の 1 件にする（「今と同じものに
-- 変える」を最初から断れるように）。
INSERT INTO password_history (user_id, password_hash, created_at)
SELECT id, password_hash, NOW() FROM users
 WHERE COALESCE(password_hash, '') <> ''
   AND NOT EXISTS (SELECT 1 FROM password_history h WHERE h.user_id = users.id);

CREATE OR REPLACE FUNCTION users_record_password_change() RETURNS trigger AS $$
BEGIN
    IF COALESCE(NEW.password_hash, '') = '' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.password_hash IS NOT DISTINCT FROM OLD.password_hash THEN
        RETURN NEW;
    END IF;
    NEW.password_changed_at := NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION users_append_password_history() RETURNS trigger AS $$
BEGIN
    IF COALESCE(NEW.password_hash, '') = '' THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.password_hash IS NOT DISTINCT FROM OLD.password_hash THEN
        RETURN NULL;
    END IF;
    INSERT INTO password_history (user_id, password_hash) VALUES (NEW.id, NEW.password_hash);
    -- 画面で選べる最大は 24 回。それより古いものは要らない。
    DELETE FROM password_history
     WHERE user_id = NEW.id
       AND id NOT IN (SELECT id FROM password_history WHERE user_id = NEW.id
                       ORDER BY created_at DESC, id DESC LIMIT 24);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_users_password_changed_at ON users;
CREATE TRIGGER trg_users_password_changed_at
    BEFORE INSERT OR UPDATE OF password_hash ON users
    FOR EACH ROW EXECUTE FUNCTION users_record_password_change();

DROP TRIGGER IF EXISTS trg_users_password_history ON users;
CREATE TRIGGER trg_users_password_history
    AFTER INSERT OR UPDATE OF password_hash ON users
    FOR EACH ROW EXECUTE FUNCTION users_append_password_history();
