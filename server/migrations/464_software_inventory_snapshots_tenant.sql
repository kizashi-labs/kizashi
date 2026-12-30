-- software_inventory_snapshots に tenant_id と RLS を与える
--
-- 463 で endpoint_software を塞いだときに残していた、同じ形の漏れです。
-- この表は「その日そのエージェントに何が入っていたか」を中身ごと持つので、
-- **他社の資産一覧の日次スナップショット**がそのまま読めます。
-- 差分 (software_inventory_diffs) の元でもあるので、いつ何が入った・消えた
-- という運用の動きまで追えます。
--
-- 実測（検証環境、2026-09-01）:
--
--   software_inventory_snapshots  relrowsecurity=f  force=f  方針 0 件
--
-- 形は 463 と同じです（451 以降の抜け道なしの方針）。理由もそちらに
-- 書いたものと同じなので繰り返しません:
--
--   NOT NULL   NULL の行はどのテナントの方針にも一致せず、静かに消えます
--   FORCE      所有者ロールにも方針を適用させます（スーパーユーザは素通り
--              するので migration は従来どおり流せます）
--   WITH CHECK 書きません。USING がそのまま WITH CHECK になります
--
-- **書き手は 1 本だけです** (store.RecordSoftwareSnapshot)。UpsertBatch の
-- トランザクションの中で呼ばれるので、endpoint_software と同じ名乗りの下で
-- 走ります。こちらも agents から tenant_id を写し、**0 行 INSERT を成功と
-- 読みません**。

ALTER TABLE software_inventory_snapshots ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE software_inventory_snapshots s
   SET tenant_id = a.tenant_id
  FROM agents a
 WHERE a.id = s.agent_id
   AND s.tenant_id IS NULL
   AND a.tenant_id IS NOT NULL;

UPDATE software_inventory_snapshots
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE software_inventory_snapshots ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS software_inventory_snapshots_tenant_idx
    ON software_inventory_snapshots(tenant_id);

ALTER TABLE software_inventory_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE software_inventory_snapshots FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS software_inventory_snapshots_tenant_isolation ON software_inventory_snapshots;
CREATE POLICY software_inventory_snapshots_tenant_isolation ON software_inventory_snapshots
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
