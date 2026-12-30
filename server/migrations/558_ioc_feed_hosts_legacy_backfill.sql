-- 558: 556 の補完で埋まらなかった、2026 年 6 月ごろの取り込みの出どころを埋める。
--
-- 556 は 2 つの手がかりで既存の行を埋めた:
--   (1) 説明文 "Auto-imported from <フィード名>"    → threat_feeds の URL
--   (2) sources[] の配布元名（urlhaus・otx など）    → 配布元のホスト
-- このどちらも持たない行が残っていた。当時の api の取り込みは BulkInsert に
-- 説明文として解析器の Threat をそのまま渡し、sources[] も source_feed も書かなかった。
--
-- 実測 (2026-11-20, 検証EC2): feed_hosts が空の 64,871 行の内訳
--   feed-auto-import（sources = custom）   56,818   テキストの一覧。Blocklist.de・CINS・
--                                                    IPsum・Feodo のどれかは行からは分からない。
--                                                    49,633 は失効済み、残りも 12-11 までに失効
--   malware_distribution（URL）              7,441   2026-06-25 15:38〜15:39 に一括で入った
--   malicious（IP）                            584   同 15:38
--   "Bergen#40.79…,-74.02…#3" の形（IP）       数十   同上
--   その他（手入力・試験用）                   数件
--
-- 埋めるのは、説明文の形から配布元が 1 つに決まるものだけ:
--
--   malware_distribution の URL   intel.parseURLhausCSV だけがこの Threat を書く
--                                  → urlhaus.abuse.ch
--   malicious の IP                intel.parseOTXReputation が Threat の無い行に付ける既定値
--   "…#緯度,経度#数" の IP          同じ解析器の当時の版が、"#" 区切りの行を空白で割って
--                                  3 つ目の塊（"市名#緯度,経度#…"）を Threat にしていた
--                                  → reputation.alienvault.com
--
-- 取り違えないための条件:
--   - sources[] が空、かつ added_by が空。手入力・ファイル取り込み（ioc_handler）は
--     added_by を書く
--   - ★added_by が空なだけでは自動取り込みの証拠にならない。added_by は
--     ON DELETE SET NULL（009）なので、作った分析者のアカウントが消されると手入力の
--     行も空になる。だから**一括で入った**ことも求める: 同じ形の行が前後 5 分以内に
--     50 行以上あること。当時の取り込みは 1〜2 分で数千行を入れている
--     （URLhaus 7,441 行が 15:38:26〜15:39:35、OTX 607 行が 15:38:15〜15:38:23）。
--     分単位で区切らないのは、URLhaus の一括が 15:38 と 15:39 の境目をまたいで
--     15:38 の分に 1 行しか無く、それを取りこぼすから
--   - 既に feed_hosts を持つ行は触らない（556 か、その後の取り込みが書いた値を優先）
--   - "Mateus"・"Upon" のような 1 語の市名は、手入力の説明文と見分けられないので埋めない
--
-- feed-auto-import の 56,818 行は埋めない。どの一覧から来たかを行が持っていないので、
-- 決めれば推測になる。期限付き（upsertIOC が 30 日の期限を書く）なので、いずれ失効する。
WITH shaped AS (
    SELECT id, created_at
      FROM ioc_entries
     WHERE feed_hosts = '{}'
       AND coalesce(sources, '{}') = '{}'
       AND added_by IS NULL
       AND created_at IS NOT NULL
       AND type = 'url'
       AND description = 'malware_distribution'
), batched AS (
    SELECT id,
           count(*) OVER (ORDER BY created_at
                          RANGE BETWEEN INTERVAL '5 minutes' PRECEDING
                                    AND INTERVAL '5 minutes' FOLLOWING) AS neighbours
      FROM shaped
)
UPDATE ioc_entries i
   SET feed_hosts = ARRAY['urlhaus.abuse.ch']
  FROM batched b
 WHERE i.id = b.id
   AND b.neighbours >= 50;

WITH shaped AS (
    SELECT id, created_at
      FROM ioc_entries
     WHERE feed_hosts = '{}'
       AND coalesce(sources, '{}') = '{}'
       AND added_by IS NULL
       AND created_at IS NOT NULL
       AND type = 'ip'
       AND (description = 'malicious'
            OR description ~ '#-?[0-9]+(\.[0-9]+)?,-?[0-9]+(\.[0-9]+)?#[0-9]+$')
), batched AS (
    SELECT id,
           count(*) OVER (ORDER BY created_at
                          RANGE BETWEEN INTERVAL '5 minutes' PRECEDING
                                    AND INTERVAL '5 minutes' FOLLOWING) AS neighbours
      FROM shaped
)
UPDATE ioc_entries i
   SET feed_hosts = ARRAY['reputation.alienvault.com']
  FROM batched b
 WHERE i.id = b.id
   AND b.neighbours >= 50;
