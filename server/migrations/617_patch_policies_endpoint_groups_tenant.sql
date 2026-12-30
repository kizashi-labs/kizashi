-- パッチの方針とジョブ（patch_policies / patch_jobs）と端末グループ（endpoint_groups）を
-- テナントごとにする
--
-- patch_*: 144 で tenant_id 列は作られたが、読み書きに使われず NULL のままだった。
-- endpoint_groups: 260 で作られたまま列も方針も無かった。テナントの admin が他テナントの
-- 方針を切り替え、ジョブを承認し、グループを変更・削除できた。
--
-- ## 既存行の寄せ方
--
-- どれも作成者の列が無く、持ち主の手がかりが無い。顧客ごとに 1 台で動かす今の形では
-- 既定テナントのもの（606 / 608 / 609 と同じ）。
--
-- 製品が入れた初期行（256 の方針 3 件・260 のグループ 2 件）も既定テナントへ寄せる
-- （利用者の決定、2026-12-23）。1 台 1 顧客の構成では見え方も編集のしかたも変わらない。
-- 2 つ目以降のテナントには初期行は見えず、自分で作る。
--
-- DEFAULT は付けない。書くのはハンドラだけで、どれも明示的に入れる。書き忘れた
-- INSERT は既定テナントへ黙って入らず、NOT NULL で落ちる。
UPDATE patch_policies
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE patch_policies ALTER COLUMN tenant_id SET NOT NULL;

UPDATE patch_jobs
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE patch_jobs ALTER COLUMN tenant_id SET NOT NULL;

ALTER TABLE endpoint_groups ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE endpoint_groups
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE endpoint_groups ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_endpoint_groups_tenant ON endpoint_groups(tenant_id, name);

-- WITH CHECK は書かない（USING がそのまま使われる。606 / 608 / 609 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。
ALTER TABLE patch_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE patch_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS patch_policies_tenant_isolation ON patch_policies;
CREATE POLICY patch_policies_tenant_isolation ON patch_policies
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE patch_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE patch_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS patch_jobs_tenant_isolation ON patch_jobs;
CREATE POLICY patch_jobs_tenant_isolation ON patch_jobs
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE endpoint_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE endpoint_groups FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS endpoint_groups_tenant_isolation ON endpoint_groups;
CREATE POLICY endpoint_groups_tenant_isolation ON endpoint_groups
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
