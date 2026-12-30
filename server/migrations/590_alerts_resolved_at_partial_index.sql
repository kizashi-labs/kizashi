-- 平均初動対応時間の KPI が、呼ぶたびに alerts を全部読んでいた（台帳 P4-41）
--
-- scheduler.SecurityKPICollector の「平均初動対応時間」は、過去 7 日に解決した
-- アラートの平均対応時間を数える:
--
--   SELECT AVG(resolved_at - created_at) FROM alerts
--   WHERE resolved_at IS NOT NULL AND resolved_at > NOW() - INTERVAL '7 days'
--
-- resolved_at を鍵に持つ索引が 1 本も無いので、プランナは表を全部読むしかない。
--
-- 実測（検証 EC2、2026-12-10、alerts 794,434 行・解決済み 134,371 行・
-- 過去 7 日に解決した行は 47 行）:
--
--   EXPLAIN (ANALYZE, BUFFERS)（edr_app・system）  Parallel Seq Scan
--     357 ms・read 151,510（単独で流したとき）
--   pg_stat_statements の累積                       8 回・平均 39.7 s・read 14 万/回
--   12-10 01:19〜09:23Z の差分                       4 回・計 249 s・read 61 万
--
-- 単独なら 0.4 秒でも、api の起動 2 分後に必ず走り、そのときはベースライン
-- 再構築（起動 30 秒後）が events を読んでいる最中なので、I/O を取り合って
-- 1 回 1〜2 分になる（04:44Z に 117 s）。api を入れ替えるたびに 1 回ずつ増える。
--
-- 解決済みの行だけを載せる部分索引にする。過去 7 日の 47 行を索引で引き、
-- 本体は 47 行ぶんだけ読む。解決済みでない 66 万行は載らないので小さい。
-- created_at・tenant_id は INCLUDE しない（引く行が少ないので本体を見に行って
-- よい。載せると書き込みのたびに更新する幅が増える）。
--
-- ★文が条件を変える（resolved_at の範囲で絞らなくなる等）と、黙って全件読みに
-- 戻る。server/internal/scheduler/security_kpi_plan_test.go が、実際の文を
-- edr_app で全テナントを名乗って EXPLAIN し、この索引を使うことを見ている。
CREATE INDEX IF NOT EXISTS idx_alerts_resolved_at
    ON alerts (resolved_at)
    WHERE resolved_at IS NOT NULL;

-- 実行時のロックについて（467・587・589 と同じ）。マイグレーションは
-- 1 ファイル＝1 トランザクションで流れる（internal/store/migrate.go）ので
-- CONCURRENTLY は使えず、作っている間 alerts への書き込みは待たされる
-- （取り込みは NATS に積まれるので欠落はしない）。検証 EC2 では 589（全行・
-- 58 MB）が api の起動から 4 秒以内に終わった。これは解決済みの 13 万行だけを載せる。
