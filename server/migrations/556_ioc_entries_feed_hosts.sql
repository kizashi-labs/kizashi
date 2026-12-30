-- 556: IOC に「どの配布元から取ったか」を残す（ioc_entries.feed_hosts）。
--
-- 配布元ごとの利用条件で行を選り分けるための記録。たとえば abuse.ch（Spamhaus）の
-- 商用契約は「警告に一致した 1 件を出すのは可、一覧として顧客に渡すのは不可」なので、
-- 契約するなら abuse.ch 由来の行を一覧の口から外す必要がある。そのためには
-- 「どの行が abuse.ch 由来か」が分からなければならないが、今の列では分からない:
--
--   source_feed  最初に入れた経路だけが書く。api の 30 分ループ（BulkInsert）は書かない
--   sources[]    取り込み形式の名前。テキストの一覧（Blocklist.de・CINS・IPsum）は
--                どれも "custom"。BulkInsert の行には何も入らない
--
-- 実測 (2026-11-19, 検証EC2): 約 139 万行のうち source_feed が空 128 万・sources も
-- 空 103 万。説明文で数えると abuse.ch 由来は約 65 万行（ThreatFox 52 万）あり、
-- source_feed で数えた 3.4 万を大きく上回った。
--
-- 値はフィード URL のホスト名（小文字。store.FeedHost）。書くのは取り込みの 2 経路
-- （store.IOCStore.BulkInsert と scheduler.FeedScheduler.upsertIOC）。手入力・
-- ファイル取り込み・外部評価のキャッシュは空のまま —— 配布元が無いので。
ALTER TABLE ioc_entries
    ADD COLUMN IF NOT EXISTS feed_hosts TEXT[] NOT NULL DEFAULT '{}';

-- 既に取り込んだ分（1）: api の取り込み（threat_feeds_handler.syncFeed）が書いた
-- 説明文 "Auto-imported from " || フィード名 [ || " [source:…" ] から、
-- threat_feeds の URL を引く。フィード名の後ろは「終わり」か " [" のどちらか。
-- LIKE を使わないのは、名前に _ や % が入ると別の名前に当たるから（460 の教訓）。
-- フィード名は一意ではない（ThreatFeedStore.Insert は同名を許す）。同じ名前が
-- 別々のホストを指すときは、どちらから来たか分からないので埋めない —— UPDATE … FROM は
-- 当たった行のどれか 1 つを勝手に使うので、推測で配布元を決めることになる。
WITH named AS (
    SELECT name,
           lower(substring(url FROM '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^@/?#]*@)?(\[[^]]*\]|[^/:?#]+)')) AS host
      FROM threat_feeds
), fh AS (
    SELECT 'Auto-imported from ' || name AS prefix, min(host) AS host
      FROM named
     GROUP BY name
    HAVING count(DISTINCT host) = 1 AND count(host) = count(*)
)
UPDATE ioc_entries i
   SET feed_hosts = array_append(i.feed_hosts, fh.host)
  FROM fh
 WHERE fh.host IS NOT NULL AND fh.host <> ''
   AND (i.description = fh.prefix
        OR left(i.description, length(fh.prefix) + 2) = fh.prefix || ' [')
   AND NOT (fh.host = ANY(i.feed_hosts));

-- 既に取り込んだ分（2）: scheduler の取り込みが sources[] に書いた配布元の名前
-- （intel.FeedEntry.Source）。名前と配布元が 1 対 1 のものだけ写す。
-- "custom"・"misp"・"taxii"・"text-feed" は配布元が分からないので写さない。
UPDATE ioc_entries i
   SET feed_hosts = ARRAY(
           SELECT DISTINCT h FROM unnest(i.feed_hosts || ARRAY(
               SELECT m.host
                 FROM (VALUES ('urlhaus',       'urlhaus.abuse.ch'),
                              ('threatfox',     'threatfox.abuse.ch'),
                              ('malwarebazaar', 'bazaar.abuse.ch'),
                              ('feodo',         'feodotracker.abuse.ch'),
                              ('otx',           'reputation.alienvault.com')) AS m(src, host)
                WHERE m.src = ANY(i.sources))) AS h
            ORDER BY h)
 WHERE i.sources && ARRAY['urlhaus', 'threatfox', 'malwarebazaar', 'feodo', 'otx'];
