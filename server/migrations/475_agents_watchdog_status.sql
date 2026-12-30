-- Migration 475: ウォッチドッグの状態と、更新に失敗した事実を端末ごとに残す。
--
-- ## なぜ要るか
--
-- ウォッチドッグの自己更新 (#1079 / #1090) は、据え付けに失敗したことを
-- 端末のログにしか残していなかった:
--
--   ウォッチドッグが .watchdog-update-failed を書く
--     → エージェントが起動時に ERROR ログへ出す
--       → **そこで終わり。サーバは何も知らない。**
--
-- これは #1076 で踏んだ型そのものである —— あのとき端末は 33 秒周期で更新を
-- 繰り返していたが、**サーバから見えるのは「更新を提示している」ことだけ**で、
-- 回り続けていることは誰も数えられなかった。同じ形を、規模を小さくして
-- 作り直していた。
--
-- ## 何を置くか
--
-- 新しい表は作らず、agents に列を足す（migration 324 の cpu_usage/memory_usage_mb と
-- 同じ形）。**表を増やすと RLS 台帳・rlsTables・dbFreeRoutes が連鎖で動く**ので、
-- 1 端末 1 行で足りるものは agents に置く。
--
--   watchdog_version      端末に入っているウォッチドッグの版。**空でありうる**
--                         （`-X main.version` が効いていない実体が出回っていた）
--   watchdog_sha256       その実体のダイジェスト。**版が無くてもこれは必ず取れる**
--                         ので、「新しいか古いか」の判定はこちらで行う
--   watchdog_status_at    最後に報告を受けた時刻。NULL = 一度も報告が無い
--                         （自己更新に対応していない古いエージェント）
--   watchdog_update_error 直近の据え付け失敗の理由。NULL = 失敗の記録なし
--   watchdog_update_error_at      その時刻
--   watchdog_update_error_sha256  据えようとした相手のダイジェスト
--
-- 失敗は**上書き**（最新の 1 件だけ）。履歴を貯める表にしなかったのは、
-- 知りたいのが「いま失敗している端末が何台あるか」だからで、そこに必要なのは
-- 最新の状態である。履歴が要ると分かったら、そのとき表を足せばよい。
ALTER TABLE agents ADD COLUMN IF NOT EXISTS watchdog_version             TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS watchdog_sha256              TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS watchdog_status_at           TIMESTAMPTZ;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS watchdog_update_error        TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS watchdog_update_error_at     TIMESTAMPTZ;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS watchdog_update_error_sha256 TEXT;

-- 「失敗している端末」を数える問い合わせのための部分インデックス。
-- 失敗は例外的なので、NULL を除いた分だけを持つ。
CREATE INDEX IF NOT EXISTS idx_agents_watchdog_update_error
    ON agents (watchdog_update_error_at DESC)
 WHERE watchdog_update_error IS NOT NULL;
