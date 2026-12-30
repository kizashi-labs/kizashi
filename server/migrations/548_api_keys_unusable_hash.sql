-- /apikeys（internal/apikeys.Manager）で作った鍵を、使えないものとして無効にする。
--
-- Manager は鍵を bcrypt で保存し、api の認証（store.APIKeyStore.FindByKey）は
-- sha256 の 16 進で引く。同じ api_keys 表なのに保存と照合の方式が違ったので、
-- /apikeys で作った鍵は**一度も認証に通らなかった**（一覧には「有効」と出ていた）。
-- 以後は Manager も sha256 で保存する。既にある bcrypt の鍵は、生の鍵が残って
-- いないので sha256 に直せない —— 無効にして理由を残し、作り直してもらう。
UPDATE api_keys
   SET enabled = false, disabled_reason = 'unusable_hash'
 WHERE left(key_hash, 2) = '$2'
   AND enabled IS DISTINCT FROM false;

COMMENT ON COLUMN api_keys.disabled_reason IS
    'なぜ無効化されたか: revoked (手動) / inactive_90_days (ローテーター) / unusable_hash (認証で引けない形で保存された鍵、migration 548)。NULL は有効、または本カラム追加以前に無効化されたもの。';
