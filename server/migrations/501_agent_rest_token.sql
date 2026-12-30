-- 501: 端末ごとの REST 用の秘密値 (X-Agent-Token) の SHA-256 を持つ列
--
-- agent 向けの REST（/agents/:id/heartbeat など）は、これまで URL の :id を
-- そのまま身元として使っていました。認証は無く、届く者は誰でも端末の行を
-- 作り、書き換え、オフラインアラートを解決させられました。
--
-- 秘密値そのものは持ちません。持つのは SHA-256 だけです（秘密値は 256 bit の
-- 乱数なので、ソルト無しのハッシュで足ります）。
--
-- NULL は「まだ秘密値を持っていない端末」です。移行モード
-- (EDR_AGENT_REST_AUTH=migrate) では、そういう端末の最初のハートビートに
-- 1 回だけ発行します。enforce では発行せず、401 を返します。
ALTER TABLE agents ADD COLUMN IF NOT EXISTS rest_token_sha256    TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS rest_token_issued_at TIMESTAMPTZ;
