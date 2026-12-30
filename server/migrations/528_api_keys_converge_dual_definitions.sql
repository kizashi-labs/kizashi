-- 528: api_keys の二重定義を 1 つの形に収束させる。
--
-- `api_keys` は **2 本の migration が `CREATE TABLE IF NOT EXISTS` で別の形を
-- 作る**表です。どちらも「無ければ作る」なので、**先に成功した方が勝ちます**:
--
--     048_api_keys.sql   … user_id NOT NULL (FK users), last_used_at, revoked
--     186_api_keys.sql   … user_id nullable, role, last_used, enabled
--
-- そして**両方の語彙が今も生きたコードから読まれています**:
--
--     internal/store/api_keys.go        … last_used_at / revoked        (048 の形)
--     internal/apikeys/manager.go       … last_used / enabled / role    (186 の形)
--     internal/scheduler/api_key_rotator.go
--         … SET enabled = false, disabled_reason = … WHERE enabled = true
--           AND last_used_at < NOW() - INTERVAL '90 days'
--           ★ 1 文のなかで **両方**を使っている
--
-- つまり「どちらかの形に片付ける」ことはできません。**正は 048 の形に
-- 186 の列を足した superset** です（208 と 439 がその方向に足し続けてきた）。
--
-- 実測 (2026-10-19): migration を番号順に全部流すと 048 が勝つので普通は
-- 揃います。ところが 048 は `users` への FK を持つため、**`users` が未作成の
-- 順序や 001 の失敗があると 048 だけ落ち、186 が後から 186 の形で作ります**。
-- その DB では store の一覧・取得が 42703 で落ち、画面には 500 が出ます
-- （`TestAPIKeyCarriesItsOwnersTenant` と
-- `TestAPIKeyWhoseOwnerHasNoTenantGetsNoTenant` がこれで落ちました）。
-- 208 は 048→186 の向きしか足さないので、**186 が勝った DB は 208 を通しても
-- last_used_at / revoked がありません。**
--
-- この migration は**どちらの形で作られた DB でも同じ形に収束**させます。
-- すべて IF NOT EXISTS か条件付きなので、048 の形で動いている既存の配備
-- （検証 EC2）では列追加は no-op です。
--
-- ★★ 挙動が 1 点変わります: `revoked` と `enabled` は**同じ状態の 2 つの綴り**
-- なのに、今はそれぞれ別の経路が片方だけを書いています。store が
-- `SET revoked = true` した鍵は manager では**まだ有効**で、rotator が
-- `SET enabled = false` した鍵は store では**まだ通る**。下のトリガが両者を
-- 1 つの状態として同期させるので、**rotator が無効化した鍵は store の
-- 認証経路でも通らなくなります**（無効側に倒す = fail-closed）。
-- `last_used_at` と `last_used` も同じ理由で同期させます —— これが揃って
-- いないと、rotator の 90 日判定は manager 経路でしか使われていない鍵を
-- 永久に見つけられません（`NULL < NOW() - INTERVAL '90 days'` は NULL）。

-- ── 1. 両方の形の列を揃える（足りない側だけが足される） ──────────────────

-- 048 側の列（186 が勝った DB には無い）
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS revoked      BOOLEAN DEFAULT false;

-- 186 / 208 / 439 側の列（048 が勝った DB には 208・439 が足しているが、
-- この migration だけで収束できるように改めて書く）
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS role            TEXT DEFAULT 'analyst';
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS enabled         BOOLEAN DEFAULT true;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS last_used       TIMESTAMPTZ;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS disabled_reason TEXT;

-- user_id は nullable が正（manager は利用者に紐づかない role ベースの鍵を作る）
ALTER TABLE api_keys ALTER COLUMN user_id DROP NOT NULL;

-- ── 2. 片方しか値を持っていない行を揃える ────────────────────────────────

-- revoked / enabled: どちらかが「無効」と言っていれば無効に倒す。
-- NULL（186 の形は nullable）も同時に正規化する。
UPDATE api_keys
   SET revoked = true, enabled = false
 WHERE COALESCE(revoked, false) OR NOT COALESCE(enabled, true);

UPDATE api_keys
   SET revoked = false, enabled = true
 WHERE NOT (COALESCE(revoked, false) OR NOT COALESCE(enabled, true))
   AND (revoked IS DISTINCT FROM false OR enabled IS DISTINCT FROM true);

-- last_used_at / last_used: 新しい方を採る（GREATEST は NULL を無視する）
UPDATE api_keys
   SET last_used_at = GREATEST(last_used_at, last_used),
       last_used    = GREATEST(last_used_at, last_used)
 WHERE last_used_at IS DISTINCT FROM last_used;

-- store は revoked / created_at / scopes を非ポインタの Go 値に Scan するので、
-- NULL が 1 件でもあると行の読み取りが落ちる。埋めてから NOT NULL にする。
UPDATE api_keys SET scopes     = ARRAY['read'] WHERE scopes     IS NULL;
UPDATE api_keys SET created_at = NOW()         WHERE created_at IS NULL;

ALTER TABLE api_keys ALTER COLUMN revoked    SET DEFAULT false;
ALTER TABLE api_keys ALTER COLUMN revoked    SET NOT NULL;
ALTER TABLE api_keys ALTER COLUMN scopes     SET DEFAULT ARRAY['read'];
ALTER TABLE api_keys ALTER COLUMN scopes     SET NOT NULL;
ALTER TABLE api_keys ALTER COLUMN created_at SET DEFAULT NOW();
ALTER TABLE api_keys ALTER COLUMN created_at SET NOT NULL;

-- ── 3. 048 にしか無い整合性（186 が勝った DB には無い） ──────────────────

-- key_hash の一意性。048 は UNIQUE 制約で張っているので、
-- **既にどちらかの形で一意索引があるときだけ飛ばす**（名前では判定しない）。
DO $do$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM pg_index i
     WHERE i.indrelid = 'api_keys'::regclass
       AND i.indisunique
       AND i.indnatts = 1
       AND i.indkey[0] = (SELECT attnum FROM pg_attribute
                           WHERE attrelid = 'api_keys'::regclass
                             AND attname  = 'key_hash')
  ) THEN
    -- 重複があれば張れない。先に測って、あれば**消さずに**諦める
    -- （どちらの鍵が本物かはこの migration には判断できない）。
    IF EXISTS (SELECT 1 FROM api_keys GROUP BY key_hash HAVING count(*) > 1) THEN
      RAISE WARNING 'api_keys.key_hash に重複があるため一意索引を張りませんでした（手で解消してください）';
    ELSE
      CREATE UNIQUE INDEX idx_api_keys_key_hash_unique ON api_keys(key_hash);
    END IF;
  END IF;
END
$do$;

-- users への FK。**NOT VALID で張る**（378 と同じ理由: 既存行に孤児が 1 件でも
-- あると ALTER が失敗し、cmd/api の起動時マイグレーションが落ちて再起動
-- ループになる。制約は「これから書かれるもの」を守るためのもの）。
DO $do$
BEGIN
  IF to_regclass('public.users') IS NOT NULL
     AND NOT EXISTS (
       SELECT 1 FROM pg_constraint
        WHERE conrelid = 'api_keys'::regclass
          AND contype  = 'f'
          AND conkey   = ARRAY[(SELECT attnum FROM pg_attribute
                                 WHERE attrelid = 'api_keys'::regclass
                                   AND attname  = 'user_id')]::smallint[]
     ) THEN
    ALTER TABLE api_keys
      ADD CONSTRAINT api_keys_user_id_fkey
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE NOT VALID;
  END IF;
END
$do$;

CREATE INDEX IF NOT EXISTS idx_api_keys_user_id  ON api_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_prefix   ON api_keys(key_prefix);
CREATE INDEX IF NOT EXISTS idx_api_keys_user     ON api_keys(user_id);

-- ── 4. 2 つの綴りを 1 つの状態にする ────────────────────────────────────
--
-- 列を揃えただけでは、**2 つの経路が同じ状態の別々の綴りを書き続けます**。
-- 書かれた側から書かれなかった側へ写すトリガで、読む場所によって
-- 結論が変わらないようにします。

CREATE OR REPLACE FUNCTION api_keys_sync_dual_spellings() RETURNS trigger
LANGUAGE plpgsql AS $fn$
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- 片方だけを明示した INSERT を揃える（manager は enabled のみ、
    -- store は どちらも書かない）。どちらかが「無効」なら無効に倒す。
    IF COALESCE(NEW.revoked, false) OR NOT COALESCE(NEW.enabled, true) THEN
      NEW.revoked := true;  NEW.enabled := false;
    ELSE
      NEW.revoked := false; NEW.enabled := true;
    END IF;
    IF NEW.last_used IS NULL THEN
      NEW.last_used := NEW.last_used_at;
    ELSIF NEW.last_used_at IS NULL THEN
      NEW.last_used_at := NEW.last_used;
    END IF;
  ELSE
    -- UPDATE: 変わった側を正とする。両方変わっていれば revoked を正とする。
    IF NEW.revoked IS DISTINCT FROM OLD.revoked THEN
      NEW.enabled := NOT COALESCE(NEW.revoked, false);
    ELSIF NEW.enabled IS DISTINCT FROM OLD.enabled THEN
      NEW.revoked := NOT COALESCE(NEW.enabled, true);
    END IF;
    IF NEW.last_used_at IS DISTINCT FROM OLD.last_used_at THEN
      NEW.last_used := NEW.last_used_at;
    ELSIF NEW.last_used IS DISTINCT FROM OLD.last_used THEN
      NEW.last_used_at := NEW.last_used;
    END IF;
  END IF;
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS trg_api_keys_sync_dual_spellings ON api_keys;
CREATE TRIGGER trg_api_keys_sync_dual_spellings
  BEFORE INSERT OR UPDATE ON api_keys
  FOR EACH ROW EXECUTE FUNCTION api_keys_sync_dual_spellings();

COMMENT ON COLUMN api_keys.revoked IS
  '048 の綴り。enabled と同じ状態を指す（trg_api_keys_sync_dual_spellings が同期）。';
COMMENT ON COLUMN api_keys.enabled IS
  '186 の綴り。revoked の否定（trg_api_keys_sync_dual_spellings が同期）。';
COMMENT ON COLUMN api_keys.last_used_at IS
  '048 の綴り。last_used と同じ値（trg_api_keys_sync_dual_spellings が同期）。';
COMMENT ON COLUMN api_keys.last_used IS
  '186 の綴り。last_used_at と同じ値（trg_api_keys_sync_dual_spellings が同期）。';
