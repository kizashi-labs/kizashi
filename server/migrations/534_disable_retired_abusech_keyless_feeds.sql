-- abuse.ch のキー無しの取得口（URLhaus / MalwareBazaar / ThreatFox）を無効にする。
--
-- 実測 (2026-10-22、検証 EC2): 3 つとも 10/21 14:38Z〜20:38Z のあいだに
-- 410 Gone を返すようになった。旧 URL はキーを付けても取れない（新しい
-- 取得口は https://<host>-api.abuse.ch/v2/files/exports/<KEY>/... で、キーを
-- URL のパスに入れる。Auth-Key ヘッダでは 404）。
--
-- 有効のまま残すと、FeedScheduler は毎回失敗し、ThreatFeedImporter は
-- （#1597 より前は）410 の HTML を「取り込み完了 count=10」と数えていた。
--
-- 新しい取得口へは移さない。abuse.ch の利用規約（2026-10-21 更新）では
-- 無料のキーは非営利利用に限られ、営利利用は Spamhaus の有料契約になる。
-- 使うかどうかは契約の判断が先。
--
-- 対象は旧ホストを指す行だけ。新しい取得口に書き換えた行や、Feodo Tracker
-- （feodotracker.abuse.ch、CC0・キー無しで今も取れる）には触れない。
-- is_active（FeedScheduler 系）と enabled（ThreatFeedImporter）の両方を倒す。
UPDATE threat_feeds
SET is_active = FALSE,
    enabled = FALSE,
    updated_at = NOW()
WHERE (url LIKE 'https://urlhaus.abuse.ch/%'
    OR url LIKE 'https://bazaar.abuse.ch/%'
    OR url LIKE 'https://threatfox.abuse.ch/%')
  AND (is_active OR enabled);
