-- 462: ueba_anomalies に重複排除キーと集計用インデックスを足す。
--
-- ── なぜ必要か ──────────────────────────────────────────────
--
-- (1) 重複排除が効いていなかった。
--     saveUEBAAnomaly の INSERT には最初から ON CONFLICT DO NOTHING が
--     付いていたが、この表の一意制約は PK (gen_random_uuid()) だけなので
--     衝突は原理的に起きない。**重複排除しているように読めて、していない。**
--     dedup_bucket は (利用者, メトリクス, 時) を一意にするための欄で、
--     Go 側が time.Now().UTC().Truncate(time.Hour) を入れる。
--
--     既存行の dedup_bucket は NULL のまま残す。btree の一意インデックスは
--     NULL 同士を衝突とみなさないので、過去行はそのまま共存できる。
--     backfill しないのは、過去行が「1時間に1件」に畳まれた結果ではなく、
--     畳まれていない生の 60 万行だからで、後から一意にはできない。
--
-- (2) insider-threat のリスクユーザ一覧が全件 seq scan になっていた。
--     検証環境で EXPLAIN ANALYZE すると 602,743 行を走査して 24 行を返すのに
--     9,027ms。行数に比例して延び続ける。集計は username / score / status /
--     created_at しか読まないので、created_at 主導の covering index を張って
--     index-only scan に落とす。

ALTER TABLE ueba_anomalies ADD COLUMN IF NOT EXISTS dedup_bucket TIMESTAMPTZ;

-- 同じ利用者・同じメトリクスは1時間に1件まで。
CREATE UNIQUE INDEX IF NOT EXISTS idx_ueba_anomalies_dedup
    ON ueba_anomalies (user_key, metric_name, dedup_bucket);

-- 時間窓つき集計 (ListUsers / GetStats / GetUserBehavior) 用。
CREATE INDEX IF NOT EXISTS idx_ueba_anomalies_created_agg
    ON ueba_anomalies (created_at DESC)
    INCLUDE (username, score, status);
