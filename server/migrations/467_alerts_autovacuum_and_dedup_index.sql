-- alerts の可視性マップが常に古く、ダッシュボードの集計が毎回ヒープを読んでいた
--
-- 実測（検証環境、2026-09-03。alerts は 797,729 行 / 2,038 MB）:
--
--   GET /api/v1/alerts/stats の集計 = 8,380 ms
--     Index Only Scan using idx_alerts_created_status_sev
--       Heap Fetches: 277,967      ← 全 797k 行の 35%
--       Buffers: shared hit=490,320 read=18,377
--
--   VACUUM (ANALYZE) alerts の直後（同一クエリ、ウォーム）= 546〜727 ms
--       Heap Fetches: 512
--       Buffers: shared hit=262,691 read=10,262
--
-- ヒープ読みが 277,967 → 約 800 になった。実行時間はバースト型インスタンスの
-- 負荷で揺れるので判定には使わないが、ヒープ読みの桁は負荷に依存しない。
--
-- なぜ古いままだったか。alerts は **追記が支配的な表** で、更新・削除は
-- トリアージ時にしか起きない。PostgreSQL の既定は
--
--   autovacuum_vacuum_scale_factor        = 0.2   （死んだタプルが 20% で起動）
--   autovacuum_vacuum_insert_scale_factor = 0.2   （挿入が 20% で起動）
--
-- なので、797k 行の表では **約 159,000 行たまるまで VACUUM が走らない**。
-- 検証環境の流量（約 1,700 件/日）だと 3 か月に 1 回である。可視性マップは
-- VACUUM でしか更新されないため、その間に挿入された行は Index Only Scan から
-- 見て「可視性不明」で、1 行ずつヒープを引きに行く。**索引は正しく選ばれていて、
-- それでも遅い**——索引を足しても直らない種類の遅さだった。
--
-- 表ごとの設定で、挿入基準の VACUUM を実際の流量に合わせる。
ALTER TABLE alerts SET (
    autovacuum_vacuum_insert_threshold    = 5000,
    autovacuum_vacuum_insert_scale_factor = 0.02,
    autovacuum_vacuum_scale_factor        = 0.05,
    autovacuum_analyze_scale_factor       = 0.02
);

-- 重複排除の部分索引が、唯一の利用者の条件の「否定」で作られていた
--
-- internal/dedup/alert_dedup.go の抽出クエリは
--
--   WHERE status = 'open' AND created_at >= NOW() - $1 AND dedup_key IS NULL
--
-- だが、索引は `WHERE (dedup_key IS NOT NULL)` で張られていた。条件が逆なので
-- **この索引は原理的に一度も使われない**。実測でも idx_scan = 0（12 MB）だった。
--
-- 条件を反転し、クエリの絞り込み列（status, created_at）を載せる。dedup_key が
-- 付いていない = まだ重複判定を受けていないアラートだけなので、索引は小さい。
DROP INDEX IF EXISTS idx_alerts_dedup_key;

CREATE INDEX IF NOT EXISTS idx_alerts_undeduped
    ON alerts (status, created_at DESC)
    WHERE dedup_key IS NULL;

-- 実行時のロックについて。マイグレーションは1ファイル＝1トランザクションで
-- 流れる（internal/store/migrate.go）ので、`CREATE INDEX CONCURRENTLY` は使えない
-- （トランザクション内では実行できない）。したがってこの索引作成の間、alerts への
-- 書き込みは待たされる。検証環境の 797,729 行・部分索引（dedup_key IS NULL の
-- 行だけ）で十数秒程度。取り込みは NATS に積まれるだけなので欠落はしないが、
-- 大きな本番表に当てる場合は流量の少ない時間帯を選ぶこと。
