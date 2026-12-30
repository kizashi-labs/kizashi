-- 520: エージェント更新の配信方法を管理画面から選べるようにする
--
-- ## なぜ要るのか
--
-- 新しい版をどう配るかは、いまのところ **`AGENT_ROLLOUT_START` 環境変数**で
-- しか決められない。変えるには `.env` を書き換えて api を再起動する必要があり、
-- 運用者は画面から触れない。
--
-- 一方、画面（`/admin/agent-update` の「更新ポリシー」）には「自動更新を
-- 有効化」のトグルと `rollout_percent` / `maintenance_window` が並んでいるが、
-- **どれも配信判定に効いていない。** 走査した結果（2026-10-08）:
--
--   * `GetUpdatePolicy` を読んでいるのは画面に返すハンドラだけ
--   * `rollout_percent` は**どこからも読まれていない（0 箇所）**
--   * 実際に配信を決めるのは `agent_rollouts.stage`（migration 505）で、
--     こちらには画面が無い（API のみ・運用者権限）
--
-- つまり「効く操作（画面が無い）」と「効かない操作（画面がある）」に分かれて
-- いた。この migration は前者に画面を与えるための土台で、`update_policy` を
-- **実際の判定が読む置き場**にする。
--
-- ## 列
--
--   delivery_mode               'manual' | 'auto'
--     manual: 新しい版はカナリアに留め、全台へは運用者が昇格させる（いまの既定）
--     auto:   カナリアに配ってから soak 時間だけ様子を見て、健全なら自動で全台
--   default_canary_hosts        新しい版の既定カナリア（空なら AGENT_CANARY_HOSTS）
--   auto_promote_after_minutes  auto のときに様子を見る時間。既定 360 分
--
-- ★**既定は `manual`。** 既存の配備の挙動を変えないため。`auto` を選ぶのは
-- 画面からの明示的な操作だけ。
--
-- soak の既定 360 分（6 時間）は、既にある
-- `EDRAgentRolloutAwaitingPromotion` のコメントが根拠:
-- 「浸す時間の目安は 6 時間（種別ごとの 0 件は鳴るまで 3〜5 時間かかる）」。
-- **新しい閾値は作らない。**

ALTER TABLE update_policy
    ADD COLUMN IF NOT EXISTS delivery_mode              TEXT    NOT NULL DEFAULT 'manual',
    ADD COLUMN IF NOT EXISTS default_canary_hosts       TEXT[]  NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS auto_promote_after_minutes INTEGER NOT NULL DEFAULT 360;

-- 綴り違いを DB で止める。**読めない値を緩い方（auto）に倒さない。**
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'update_policy_delivery_mode_chk'
    ) THEN
        ALTER TABLE update_policy
            ADD CONSTRAINT update_policy_delivery_mode_chk
            CHECK (delivery_mode IN ('manual', 'auto'));
    END IF;
END $$;

-- soak は 0 を許さない。0 だと「様子を見る」が成立せず、auto が
-- 「出たらすぐ全台」と同じになる（それは画面上では別の選択肢であるべき）。
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'update_policy_soak_chk'
    ) THEN
        ALTER TABLE update_policy
            ADD CONSTRAINT update_policy_soak_chk
            CHECK (auto_promote_after_minutes BETWEEN 15 AND 10080);
    END IF;
END $$;

COMMENT ON COLUMN update_policy.delivery_mode IS
    'manual=運用者が全台へ昇格 / auto=カナリアが健全なら自動昇格（migration 520）';
COMMENT ON COLUMN update_policy.default_canary_hosts IS
    '新しい版の既定カナリア。空なら AGENT_CANARY_HOSTS（migration 520）';
COMMENT ON COLUMN update_policy.auto_promote_after_minutes IS
    'auto のとき様子を見る時間（分）。既定 360 = 6 時間（migration 520）';

-- 行が無い配備（182 の INSERT が流れていない等）でも読めるようにしておく。
INSERT INTO update_policy(id) VALUES(1) ON CONFLICT DO NOTHING;
