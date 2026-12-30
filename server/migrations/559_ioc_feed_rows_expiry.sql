-- 559: フィード由来なのに期限の無い IOC に期限を与える。
--
-- IOC の期限は「フィードに載り続ける限り 30 日先へ延びる」設計で、期限を過ぎた行は
-- scheduler.IOCExpirySweeper が 1 時間ごとに無効にする（expires_at IS NOT NULL の行だけ）。
-- ところが取り込みの 2 経路のうち store.IOCStore.BulkInsert（api のフィード同期）は
-- expires_at も last_seen も書いていなかったので、この経路で入った行は
-- フィードから消えても永久に有効のまま残っていた。BulkInsert は同じ PR で直した。
--
-- 実測 (2026-11-20, 検証EC2):
--   有効で期限なし   1,027,334 行（期限付きは 86,092 行）
--     threatfox.abuse.ch   518,462   10-21 以降だれも更新していない（フィードは 10-27 から停止）
--     lists.blocklist.de   257,919
--     cinsscore.com        155,597
--     bazaar.abuse.ch       40,708
--     urlhaus.abuse.ch      27,500
--   下の式で期限を付けると、919,603 行が 1 日以内に失効する
--
-- 期限 = 最後に載っていたと分かる時刻（last_seen と updated_at の遅いほう）+ 30 日。
-- ただし最低でも「今から 1 日後」にする。今もフィードに載っている行は、直した
-- BulkInsert が次の同期（30 分〜1 時間ごと）で期限を延ばし、失効していれば有効に戻す。
-- 猶予の 1 日は、その同期が走る前に一斉に無効にして検知を落とさないため。
--
-- 対象はフィード由来と分かる行だけ:
--   - feed_hosts を持つ（556・558 と、その後の取り込みが書いた）
--   - 558 と同じ条件の古い行（558 より先にこれが当たる DB でも取りこぼさない）。
--     説明文の形に加えて「同じ形の行が前後 5 分以内に 50 行以上」を求めるのも 558 と同じ
--     —— added_by は ON DELETE SET NULL なので、作成者が消された手入力と見分けるため
-- 手入力の行（added_by あり）と、外部評価のキャッシュ・STIX 取り込みなど
-- 配布元を持たない行には触らない。既に期限のある行にも触らない。
WITH legacy_shaped AS (
    SELECT id, created_at,
           CASE WHEN type = 'url' THEN 'urlhaus' ELSE 'otx' END AS shape
      FROM ioc_entries
     WHERE feed_hosts = '{}'
       AND COALESCE(sources, '{}') = '{}'
       AND added_by IS NULL
       AND expires_at IS NULL
       AND created_at IS NOT NULL
       AND ((type = 'url' AND description = 'malware_distribution')
            OR (type = 'ip' AND (description = 'malicious'
                                 OR description ~ '#-?[0-9]+(\.[0-9]+)?,-?[0-9]+(\.[0-9]+)?#[0-9]+$')))
), legacy AS (
    SELECT id
      FROM (SELECT id,
                   count(*) OVER (PARTITION BY shape ORDER BY created_at
                                  RANGE BETWEEN INTERVAL '5 minutes' PRECEDING
                                            AND INTERVAL '5 minutes' FOLLOWING) AS neighbours
              FROM legacy_shaped) b
     WHERE neighbours >= 50
)
UPDATE ioc_entries
   SET expires_at = GREATEST(
           GREATEST(COALESCE(last_seen, created_at), COALESCE(updated_at, created_at)) + INTERVAL '30 days',
           NOW() + INTERVAL '1 day')
 WHERE expires_at IS NULL
   AND added_by IS NULL
   AND (feed_hosts <> '{}' OR id IN (SELECT id FROM legacy));
