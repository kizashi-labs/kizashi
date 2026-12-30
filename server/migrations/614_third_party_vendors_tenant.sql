-- 取引先（third_party_vendors）とその評価（vendor_assessments）をテナントごとにする
--
-- 098 で作られたまま tenant_id も方針も無かった（474 は項目を足しただけ）。
-- /vendor-risk と /admin/vendor-assessments の読み書きは条件なしか `WHERE id = $1`
-- だけで:
--
--	ログインした全員（viewer も）が、全テナントの取引先と評価の所見を読める
--	analyst が他テナントの取引先を書き換え、評価を付けてリスクの点を変えられる
--	テナントの admin が他テナントの取引先を、評価ごと削除できる
--	評価案件の作成が取引先を名前だけで引き当て、他テナントの行に載る
--
-- ## 既存行の寄せ方
--
-- 取引先: 作成者の列が無く、持ち主の手がかりが無い。顧客ごとに 1 台で動かす今の
-- 形では既定テナントのもの（606 / 608 / 609 と同じ）。評価した人（assessor_id）からは
-- 引かない —— 他テナントの取引先を評価できていたので、持ち主の証拠にならない。
-- 評価: 親の取引先のテナントを写す。
--
-- ## DEFAULT は付けない
--
-- 書くのは handlers と store の 3 か所だけで、どれも明示的に入れる。書き忘れた
-- INSERT は既定テナントへ黙って入らず、NOT NULL で落ちる。
ALTER TABLE third_party_vendors ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE third_party_vendors
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE third_party_vendors ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_vendors_tenant ON third_party_vendors(tenant_id, risk_score DESC);

ALTER TABLE vendor_assessments ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE vendor_assessments a
   SET tenant_id = v.tenant_id
  FROM third_party_vendors v
 WHERE v.id = a.vendor_id
   AND a.tenant_id IS NULL;

ALTER TABLE vendor_assessments ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_vendor_assessments_tenant ON vendor_assessments(tenant_id, assessed_at DESC);

-- WITH CHECK は書かない（USING がそのまま使われる。606 / 608 / 609 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。
ALTER TABLE third_party_vendors ENABLE ROW LEVEL SECURITY;
ALTER TABLE third_party_vendors FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS third_party_vendors_tenant_isolation ON third_party_vendors;
CREATE POLICY third_party_vendors_tenant_isolation ON third_party_vendors
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE vendor_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE vendor_assessments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS vendor_assessments_tenant_isolation ON vendor_assessments;
CREATE POLICY vendor_assessments_tenant_isolation ON vendor_assessments
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
