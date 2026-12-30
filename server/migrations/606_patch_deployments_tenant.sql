-- パッチ配布（patch_deployments）とその結果（patch_deployment_results）に
-- tenant_id と RLS を与える
--
-- 102 で作られたまま、027 のマルチテナント化からも 450/451 の RLS からも
-- 漏れていた。tenant_id 列も方針も無く、読み書きは全部 `WHERE id = $1` だけ:
--
--	テナント A の管理者が、B のパッチ配布を一覧・変更・削除・予約できる
--	A の「今すぐ配布」が、B の配布を名指しで動かせる
--	配布の対象を OS で選ぶと、**全テナントの端末**を対象に入れる
--	集計（/patches/stats）の成功率と適用率が全テナントを混ぜて数える
--
-- 手本は 604（soar_configs）と 463（endpoint_software）。順番も同じ:
-- 列を足す → 既存行を既定テナントへ → DEFAULT → NOT NULL → 方針。
--
-- ## 既存行の寄せ方
--
-- patch_deployments: 持ち主の手がかりは created_by（作った利用者）だけで、
-- 入っていない行もある。顧客ごとに 1 台で動かす今の形では既存の配布は
-- 既定テナントのもの。604 / 328 と同じく既定テナントへ寄せる。
--
-- patch_deployment_results: 親の配布のテナントを写す（結果は配布に従う）。
--
-- ## DEFAULT
--
-- 328 と同じ式。ハンドラは明示的にも tenant_id を入れる（DEFAULT だけに
-- 頼ると、テナントを持たない ctx から書いたときに既定テナントへ黙って入るため）。
ALTER TABLE patch_deployments ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE patch_deployments
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE patch_deployments
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(current_setting('app.tenant_id', true), '')::uuid,
        '00000000-0000-0000-0000-000000000001'
    );
ALTER TABLE patch_deployments ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_patch_deployments_tenant ON patch_deployments(tenant_id);

ALTER TABLE patch_deployment_results ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE patch_deployment_results r
   SET tenant_id = d.tenant_id
  FROM patch_deployments d
 WHERE d.id = r.deployment_id
   AND r.tenant_id IS NULL;

ALTER TABLE patch_deployment_results
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(current_setting('app.tenant_id', true), '')::uuid,
        '00000000-0000-0000-0000-000000000001'
    );
ALTER TABLE patch_deployment_results ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_patch_results_tenant ON patch_deployment_results(tenant_id);

-- WITH CHECK は書かない（USING がそのまま WITH CHECK に使われる。463 / 604 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。
ALTER TABLE patch_deployments ENABLE ROW LEVEL SECURITY;
ALTER TABLE patch_deployments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS patch_deployments_tenant_isolation ON patch_deployments;
CREATE POLICY patch_deployments_tenant_isolation ON patch_deployments
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE patch_deployment_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE patch_deployment_results FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS patch_deployment_results_tenant_isolation ON patch_deployment_results;
CREATE POLICY patch_deployment_results_tenant_isolation ON patch_deployment_results
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
