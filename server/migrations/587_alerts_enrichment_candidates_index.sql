-- エンリッチの候補探しが 30 秒ごとに alerts を全部読んでいた（台帳 P4-39 ①）
--
-- internal/api/handlers/alert_enrichment_pipeline.go の候補探しは
--
--   WHERE enrichment IS NULL OR COALESCE(enrichment->>'status','') = $1
--   ORDER BY created_at DESC LIMIT 20
--
-- だった。検証 EC2（2026-12-08、alerts 793,662 行・2,026 MB）では全行が既に
-- enrichment を持っていて（done 787,211 / status 無し 6,451 / NULL 0 / pending 0）、
-- 20 行が見つからないので `alerts_created_at_idx` を**末尾まで**たどり、
-- 79 万行のヒープを全部読んで 0 行を返していた:
--
--   1 回  1.04〜1.12s  約 61 万バッファ（hit 50 万 / read 10 万）
--   3 回続けても温まらない（alerts 2 GB > shared_buffers 959 MB）
--   1 時間で alerts の idx_tup_fetch 9,783 万 ≈ 120 回 × 79 万行
--
-- 候補だけを持つ部分索引を張る。候補は「まだ手を付けていない」か「操作員が
-- エンリッチを押した」アラートだけなので、平常時はほぼ空で、LIMIT 20 は
-- この索引を先頭から読んで止まる。
--
-- ★**述語はクエリ（`enrichCandidateWhere`）と同じ形であること。** プランナは
-- クエリの WHERE が索引の述語を含意すると証明できたときしか部分索引を使わない。
-- ★**クエリ側は 'pending' を直書きにしてある。** `$1` のままだと、pgx が準備した
-- 文が generic plan になったとき値が分からず、この索引は使われない。
-- server/internal/api/handlers/alert_enrichment_candidates_plan_test.go が、
-- 実際のクエリ文を EXPLAIN にかけてこの索引を通ることを確かめている。
CREATE INDEX IF NOT EXISTS idx_alerts_enrichment_candidates
    ON alerts (created_at DESC)
    WHERE enrichment IS NULL OR (enrichment->>'status') = 'pending';

-- 実行時のロックについて（467 と同じ）。マイグレーションは 1 ファイル＝1 トラン
-- ザクションで流れる（internal/store/migrate.go）ので `CREATE INDEX CONCURRENTLY`
-- は使えず、作成の間 alerts への書き込みは待たされる。部分索引でも表は 1 回
-- 全部読む（検証 EC2 の 2 GB で十数秒〜数十秒の見込み。測っていない）。
-- 取り込みは NATS に積まれるだけなので欠落はしないが、大きな本番表に当てる
-- 場合は流量の少ない時間帯を選ぶこと。
