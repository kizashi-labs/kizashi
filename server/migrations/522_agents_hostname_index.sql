-- 522: agents(hostname) に索引を張る
--
-- ★**ハートビートごとに agents の全件走査が 1 回走っていました。**
--
-- #1187 が二重登録の検出を `UpdateLastSeen` の upsert と同じ文に入れた
-- （`store/agents.go`）。同じホスト名で ID が違う行を LEFT JOIN で探す:
--
--     LEFT JOIN agents dup
--            ON dup.hostname = up.hostname
--           AND dup.id != up.id
--           AND dup.status != 'deleted'
--
-- 検出そのものは正しい。**hostname に索引が無い**（001 以降 052/069/191 の
-- 索引追加でも張られていない）ので、この JOIN は毎回 seq scan になる。
-- ハートビートは端末ごとに分のオーダーで来るので、端末数 × 頻度の回数だけ
-- 全件走査が走る。
--
-- 実測（PostgreSQL 16.13、agents 50,000 行・うち 1% が 'deleted'、
-- EXPLAIN (ANALYZE, BUFFERS)）:
--
--                     索引なし                    この索引あり
--   JOIN の計画        Seq Scan 49,485 行          Index Scan (hostname = up.hostname)
--   cost              1428.62                     8.31
--   shared buffers    630                         14
--
-- 索引の大きさは 50,000 行で 1,536 kB。
--
-- **部分索引にしてある。** 退役した行（`status = 'deleted'`、migration 485）は
-- この JOIN が明示的に除外しているので、索引に入れる必要がない。述語が
-- クエリ側の `dup.status != 'deleted'` を含むので、プランナはこの索引を
-- 使える（実測で Index Scan に変わることを確認済み）。値が増えた
-- `NOT IN (...)` になっても、部分索引の述語より狭い条件なので使える。
--
-- CONCURRENTLY は使わない。`internal/store/migrate.go` は各ファイルを
-- トランザクションで包むので、CREATE INDEX CONCURRENTLY はそこで失敗する。
CREATE INDEX IF NOT EXISTS idx_agents_hostname_live
    ON agents (hostname)
    WHERE status <> 'deleted';

COMMENT ON INDEX idx_agents_hostname_live IS
    'UpdateLastSeen の二重登録検出 JOIN 用。退役行は JOIN 側が除くので含めない';
