-- Migration 509: 更新を提示した事実を端末ごとに残す。
--
-- ## なぜ要るか
--
-- 2026-09-29、RHEL 機 LINUX-ENDPOINT-01 は 1.4.20 の提示を受けて新しい実体を
-- 置き、終了コード 0 で終わった。ウォッチドッグが居なかったので誰も起こさず、
-- **約 3 時間テレメトリが途絶えた。サーバから見えたのは「オフライン」だけ**で、
-- 電源断や回線断と見分ける材料が何も無かった。
--
-- update-check は更新を返しても何も記録していなかった。「最後にサーバがした
-- ことは、この端末に更新を提示したことだった」が残っていれば、
--
--   提示の直後に last_seen が止まり、版は提示したものに変わっていない
--
-- として、**更新が原因で黙った端末**を他のオフラインから分けられる。
--
-- ## 何を置くか
--
-- agents に 2 列（migration 475 と同じく、1 端末 1 行の事実は新しい表にしない。
-- 表を増やすと RLS 台帳・rlsTables・dbFreeRoutes が連鎖で動く）。
--
--   update_offered_version  最後に提示した版
--   update_offered_at       最後に提示した時刻
--
-- **上書き**（最新の 1 回だけ）。知りたいのは「いま、提示の直後に黙っている
-- 端末があるか」で、要るのは最新の提示である。
ALTER TABLE agents ADD COLUMN IF NOT EXISTS update_offered_version TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS update_offered_at      TIMESTAMPTZ;

-- 「提示の直後に黙った端末」を引く問い合わせのための部分インデックス。
CREATE INDEX IF NOT EXISTS idx_agents_update_offered_at
    ON agents (update_offered_at DESC)
 WHERE update_offered_at IS NOT NULL;
