-- 490_alert_merged_into.sql
--
-- 重複排除で畳まれたアラートが「どのアラートに統合されたか」を列で持つ (#1256)。
--
-- ★ dedup_count では回数を出せない。2026-09-25 の実機検証（WIN-ENDPOINT-01）で
--   ウォッチドッグを 3 回止めたとき:
--
--     [Sigma] EDR Watchdog Missing       3 行  open 1
--     [Sigma] EDR Watchdog Missing (DB)  3 行  open 0
--
--   ビルトインと rules テーブルが同じ停止を 1 件ずつ鳴らし、二重エンジン統合
--   (deduplicateByTechnique) も dedup_count を足す。停止 1 回で dedup_count=1、
--   3 回で 3 前後（tick の間合い次第）になり、本当の回数 3 と合わない。
--
--   回数は「統合された行の数」ではなく「統合された行が指す**異なる証拠**の数」
--   である。同じ停止を 2 つのエンジンが鳴らした 2 行は event_ids が同じなので
--   1 回と数えられる。その数え方には、統合先を行から辿れることが要る。
--   統合先はこれまで description の文字列 '[重複排除: <id> に統合]' にしか
--   無かった。
--
-- 統合先は常に「いま open の最上位」を指す（統合のたびに付け替える）。
-- 連鎖を辿らずに WHERE merged_into = X だけで数えられるようにするため。

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS merged_into UUID;

CREATE INDEX IF NOT EXISTS idx_alerts_merged_into
    ON alerts(merged_into) WHERE merged_into IS NOT NULL;

-- 既存の統合を起こし直す処理は 491 に分けてある。migrate.go はファイルごとに
-- 1 トランザクションで流すので、同じファイルに置くと ALTER TABLE の
-- ACCESS EXCLUSIVE を全表走査のあいだ握り続け、alerts の読み書きが止まる
-- （100 万行・印付き 10 万行で 11.7 秒、#1265 のレビューで実測）。
