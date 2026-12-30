-- alerts に「この行が DB に入った時刻」を足す。
--
-- **`created_at` は、この製品が行を作った時刻とは限らない。** Wazuh 取り込み
-- (`internal/api/handlers/ingest_handler.go`) は payload.Timestamp をそのまま
-- created_at に入れる。溜まっていたアラートが後から届くと、created_at は
-- 過去の時刻になる。作成数を created_at で数えると、その分が永久に漏れる。
--
-- NOT NULL を付けず、既定値だけを置くのは**書き換えを避けるため**。
-- `now()` は行ごとに評価されるので、NOT NULL DEFAULT を最初から付けると
-- 全行の書き換えが走る（alerts は大きい）。既存行は NULL のままで、
-- 「この列が入る前からある行」と読める。新しい行には DB が時刻を入れる。
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS ingested_at TIMESTAMPTZ;
ALTER TABLE alerts ALTER COLUMN ingested_at SET DEFAULT now();

-- 直近の窓を数えるための索引。部分索引にして、既存の NULL 行を含めない。
CREATE INDEX IF NOT EXISTS idx_alerts_ingested_at
    ON alerts (ingested_at)
    WHERE ingested_at IS NOT NULL;
