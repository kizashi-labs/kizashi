-- ダッシュボードのアラート集計が alerts を毎回全部読んでいた（台帳 P4-39 ③）
--
-- store.AlertStats（GET /api/v1/alerts/stats・GET /api/v1/dashboard・レポート）は
-- 全期間の件数を状態別・深刻度別に数える。467 の時点（2026-09-03）では
-- idx_alerts_created_status_sev (created_at, status, severity) の
-- **Index Only Scan** で答えていた。
--
-- その後、文が読む列が 2 つ増えた。どちらもこの索引に無いので、プランナは
-- 索引だけでは答えられず、表を全部読む形に変わった:
--
--   agent_id   退役端末のアラートを除く NOT EXISTS（#2040、2026-11-20）
--   tenant_id  alerts の RLS（edr_app で読むとポリシーの述語が足される）
--
-- 実測（検証 EC2、2026-12-10、alerts 793,908 行・ヒープ 1,265 MB・edr_app で
-- テナントを名乗って EXPLAIN ANALYZE）:
--
--   Parallel Seq Scan on alerts   37.7 s（冷えた状態）  read 152,090 / hit 9,861
--   pg_stat_statements（12-09 04:12〜12:07Z）  23 回・平均 788 ms・read 269 万
--                                 ＝ alerts の読みの 83%
--
-- 同じ鍵の索引に、増えた 2 列を INCLUDE で載せて置き換える。鍵の列と順序は
-- 旧索引と同じなので、旧索引を使っていた文はそのまま新しい索引を使える。
-- 旧索引を残すと alerts の索引が 1 本増え、書き込みのたびに両方を更新する
-- （alerts には既に 24 本ある）。
--
-- ★Index Only Scan が速いのは可視性マップが新しい間だけ（467 参照）。467 の
-- 表ごとの autovacuum 設定が効いている前提である（12-10 時点で relallvisible
-- 152,467 / relpages 161,908 ＝ 94%）。
--
-- ★文がまた別の列を読むようになると、この索引では答えられなくなり、黙って
-- 全件読みに戻る。server/internal/store/alert_stats_plan_test.go が、実際の文を
-- edr_app でテナントを名乗って EXPLAIN し、Index Only Scan であることを見ている。
DROP INDEX IF EXISTS idx_alerts_created_status_sev;

CREATE INDEX IF NOT EXISTS idx_alerts_stats_cover
    ON alerts (created_at DESC, status, severity)
    INCLUDE (tenant_id, agent_id);

-- 実行時のロックについて（467・587 と同じ）。マイグレーションは 1 ファイル＝
-- 1 トランザクションで流れる（internal/store/migrate.go）ので
-- `CREATE INDEX CONCURRENTLY` は使えず、作成の間 alerts への書き込みは待たされる。
-- 取り込みは NATS に積まれるだけなので欠落はしない。所要時間は検証 EC2 で
-- 反映するときに測る（587 は部分索引で 0.76 秒。これは全行を載せるので長い）。
