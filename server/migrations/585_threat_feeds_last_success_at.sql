-- 585: threat_feeds に「最後に取り込みが成功した時刻」を足す。
--
-- last_sync_at は取得に失敗しても進む（scheduler の processFeeds は失敗時にも
-- 再試行の嵐を避けるために last_sync_at を今にする）。だから last_sync_at では
-- 「フィードが止まっている」を判定できなかった（マルウェアファミリーの画面、P3-1）。
--
-- 既存の行は、最後の同期が 1 件以上を取り込んでいたなら、その時刻を成功とみなす。
-- 0 件の行は成功か失敗か区別できないので NULL のまま（成功を作らない）。
ALTER TABLE threat_feeds ADD COLUMN IF NOT EXISTS last_success_at TIMESTAMPTZ;

UPDATE threat_feeds
   SET last_success_at = last_sync_at
 WHERE last_success_at IS NULL
   AND last_sync_at IS NOT NULL
   AND COALESCE(last_count, 0) > 0;
