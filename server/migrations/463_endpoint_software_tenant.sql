-- endpoint_software に tenant_id と RLS を与える
--
-- **462 から 463 に付け替えました（2026-09-02）。** #950（この migration）と
-- #949（`462_ueba_anomalies_dedup_and_index.sql`）が同じ 462 を取り、
-- 両方とも個別には CI 緑のまま main に入って `Merge Gate (番号の衝突)` が
-- 赤になりました。**番号の衝突は互いの diff に現れないので、競合検査にも
-- PR のチェックにも映りません**（merge-gate.yml の冒頭に同じ事例が
-- 記録されています）。
--
-- 動かしたのはこちらです。#949 の 462 は検証環境の `schema_migrations` に
-- **既に適用済み**で、こちらは未適用でした —— 記録が無い側を動かせば
-- 副作用がありません。
--
-- この表は 016 で作られたまま、**027 のマルチテナント化からも、450/451 の
-- RLS の作り込みからも漏れていました** —— tenant_id 列も方針もありません。
-- 実測（2026-09-01、migration 適用済み DB）: `pg_policies` に
-- endpoint_software の行は 0、`relrowsecurity` も false。
--
-- #937 は当座の処置として、読み出し 2 本 (ListByAgent / SearchAcrossAgents) を
-- `agents` と JOIN させ、**agents 側の方針から分離を借りて**塞ぎました。
-- 借り物なので、agents の方針が緩めばここも緩みます。この migration が
-- 本筋（この表自身がテナントを持ち、自身の方針で絞る）です。
--
-- ## 順番
--
-- 列を足す → agents から埋める → 埋め残しを既定テナントへ → NOT NULL →
-- 方針。**NOT NULL を先に置くと、埋める前に落ちます。**
--
-- ## NOT NULL にする理由
--
-- NULL を許すと、その行はどのテナントでも読めない（方針が一致しない）ぶん
-- **静かに消えます**。書き手が tenant_id を入れ忘れたとき、23502 で
-- はっきり落ちる方を選びます。store.UpsertBatch は agents から引いて入れ、
-- **引けなかったら 0 行 INSERT を成功と読まずにエラーを返します**。
--
-- ## FORCE を付ける理由
--
-- 所有者 (edr) は方針を素通りします。FORCE は所有者にも適用させます
-- （agents と同じ形。`relforcerowsecurity = t`）。**スーパーユーザは
-- FORCE でも素通りする**ので、migration はこれまで通り流せます。
-- 本番/検証の api は `APP_DATABASE_URL` で非スーパーユーザ `edr_app`
-- として繋いでいることを実測で確認済み（2026-09-01）。
--
-- ## 抜け道は最初から持たせません
--
-- 450 が足した名乗り (`= 'system'`) だけを持つ、451 以降と同じ形です。
-- 「app.tenant_id が未設定なら全行」は書きません。背景の仕事は
-- cmd/api/main.go が根の ctx に `store.WithSystemAccess` を張っており、
-- 脆弱性スキャナー (endpoint_software の唯一の背景読み手) もその下です。

ALTER TABLE endpoint_software ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE endpoint_software es
   SET tenant_id = a.tenant_id
  FROM agents a
 WHERE a.id = es.agent_id
   AND es.tenant_id IS NULL
   AND a.tenant_id IS NOT NULL;

-- agents 側が NULL のままの端末（027 以前の残り）は既定テナントへ。
UPDATE endpoint_software
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE endpoint_software ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS endpoint_software_tenant_idx ON endpoint_software(tenant_id);

ALTER TABLE endpoint_software ENABLE ROW LEVEL SECURITY;
ALTER TABLE endpoint_software FORCE ROW LEVEL SECURITY;

-- WITH CHECK は書きません。**書かないと USING がそのまま WITH CHECK に
-- なります**（PostgreSQL の既定）ので、INSERT / UPDATE も同じ条件で絞られます。
-- 書き込みだけ別に足すと、2 つの条件がずれたときに読めない行が書けます
-- （migration 446 / 450 と同じ判断）。
DROP POLICY IF EXISTS endpoint_software_tenant_isolation ON endpoint_software;
CREATE POLICY endpoint_software_tenant_isolation ON endpoint_software
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
