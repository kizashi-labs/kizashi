-- 491_alert_merged_into_backfill.sql
--
-- 490 で足した alerts.merged_into を、既存の統合について起こし直す (#1256)。
-- 490 と分けてあるのは、ALTER TABLE の ACCESS EXCLUSIVE を全表走査のあいだ
-- 握らないため（migrate.go はファイルごとに 1 トランザクション）。ここで取る
-- のは更新する行の行ロックだけ。

-- 既存の統合を description の印から起こす。
--
-- 印は 2 種類あり、どちらも「重複排除: <uuid> に統合」を含む:
--   ' [重複排除: <uuid> に統合]'            (title パス)
--   ' [二重エンジン重複排除: <uuid> に統合]' (technique パス)
-- 統合された行は resolved になるので、統合は 1 行につき 1 回しか起きない。
-- 候補は open 以外に絞る。resolved だけにすると、統合後に false_positive 等へ
-- 付け替えられた行（FP-soak の採点はアラートを false_positive にする）を
-- 取りこぼし、過去分の回数が少なく出る。open に戻された行は数えない側に置く
-- （回数の数え方も open の行は数えない。store.occurrencesSQL）。
UPDATE alerts
SET merged_into = substring(description FROM '重複排除: ([0-9a-f-]{36}) に統合')::uuid
WHERE merged_into IS NULL
  AND status <> 'open'
  AND description LIKE '%重複排除: %に統合]%'
  AND description ~ '重複排除: [0-9a-f-]{36} に統合';

-- 連鎖を根まで畳む（D → B2 → B1 を D → B1 に）。
--
-- 連鎖は、統合先だった行が後から別の行に統合されたときにできる（title パスの
-- 生き残り B2 が、technique パスで古い B1 に畳まれる等）。段数に上限は無いので
-- 1 段だけ畳むのでは足りない。循環は起きない（統合された行は resolved になり、
-- open だけを対象にする両パスの候補から外れる）が、念のため深さで打ち切る。
WITH RECURSIVE chain(id, root, depth) AS (
    SELECT id, merged_into, 1 FROM alerts WHERE merged_into IS NOT NULL
    UNION ALL
    SELECT c.id, a.merged_into, c.depth + 1
    FROM chain c JOIN alerts a ON a.id = c.root
    WHERE a.merged_into IS NOT NULL AND c.depth < 32
), roots AS (
    SELECT DISTINCT ON (id) id, root FROM chain ORDER BY id, depth DESC
)
UPDATE alerts
SET merged_into = roots.root
FROM roots
WHERE alerts.id = roots.id
  AND alerts.merged_into IS DISTINCT FROM roots.root;
