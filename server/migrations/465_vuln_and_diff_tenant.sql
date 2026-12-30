-- vulnerabilities / vulnerability_findings / software_inventory_diffs に
-- tenant_id と RLS を与える
--
-- 463 (endpoint_software) / 464 (software_inventory_snapshots) と同じ形です。
-- 3 表とも `agent_id` で端末に紐づく実データで、方針がありませんでした。
--
-- 実測（検証環境、2026-09-01）:
--
--   vulnerabilities           233 行  relrowsecurity=f  方針 0 件
--   vulnerability_findings      0 行  relrowsecurity=f  方針 0 件
--   software_inventory_diffs    0 行  relrowsecurity=f  方針 0 件
--
-- **脆弱性の 2 表が、この一連でいちばん実害が大きい**と見ています。
-- 「他社がどの CVE に、どの版で晒されているか」は、攻撃側にとって
-- そのまま下見の結果になります。
--
-- ## vulnerability_findings だけ agent_id が NULL 可
--
-- 端末に紐づかない発見（手で入れたもの等）を許す設計なので、そこは
-- 既定テナントに寄せます。**列自体は NOT NULL にします** —— NULL の
-- tenant_id はどの方針にも一致せず、静かに消えるためです。
--
-- ## 書き手
--
--   vulnerabilities           3 本（スキャナ / API / Wazuh 連携）
--   software_inventory_diffs  1 本（UpsertDiff）
--   vulnerability_findings    0 本（コード上は UPDATE のみ）
--
-- **どれも `(SELECT a.tenant_id FROM agents a WHERE a.id = $n)` で写します。**
-- 端末が見えなければ NULL になり、NOT NULL 制約が 23502 で落とします ——
-- `ON CONFLICT DO NOTHING` を持つ書き手があるので、「0 行だった」を
-- 失敗の合図には使えません（重複なのか、端末が見えなかったのか区別が
-- 付かない）。**NULL で落とす形なら、そこが常にはっきりします。**

-- ── vulnerabilities ─────────────────────────────────────────────────────────
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE vulnerabilities v SET tenant_id = a.tenant_id
  FROM agents a WHERE a.id = v.agent_id AND v.tenant_id IS NULL AND a.tenant_id IS NOT NULL;
UPDATE vulnerabilities SET tenant_id = '00000000-0000-0000-0000-000000000001' WHERE tenant_id IS NULL;

ALTER TABLE vulnerabilities ALTER COLUMN tenant_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS vulnerabilities_tenant_idx ON vulnerabilities(tenant_id);
ALTER TABLE vulnerabilities ENABLE ROW LEVEL SECURITY;
ALTER TABLE vulnerabilities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS vulnerabilities_tenant_isolation ON vulnerabilities;
CREATE POLICY vulnerabilities_tenant_isolation ON vulnerabilities
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

-- ── vulnerability_findings ──────────────────────────────────────────────────
ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE vulnerability_findings f SET tenant_id = a.tenant_id
  FROM agents a WHERE a.id = f.agent_id AND f.tenant_id IS NULL AND a.tenant_id IS NOT NULL;
UPDATE vulnerability_findings SET tenant_id = '00000000-0000-0000-0000-000000000001' WHERE tenant_id IS NULL;

ALTER TABLE vulnerability_findings ALTER COLUMN tenant_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS vulnerability_findings_tenant_idx ON vulnerability_findings(tenant_id);
ALTER TABLE vulnerability_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vulnerability_findings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS vulnerability_findings_tenant_isolation ON vulnerability_findings;
CREATE POLICY vulnerability_findings_tenant_isolation ON vulnerability_findings
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

-- ── software_inventory_diffs ────────────────────────────────────────────────
ALTER TABLE software_inventory_diffs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE software_inventory_diffs d SET tenant_id = a.tenant_id
  FROM agents a WHERE a.id = d.agent_id AND d.tenant_id IS NULL AND a.tenant_id IS NOT NULL;
UPDATE software_inventory_diffs SET tenant_id = '00000000-0000-0000-0000-000000000001' WHERE tenant_id IS NULL;

ALTER TABLE software_inventory_diffs ALTER COLUMN tenant_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS software_inventory_diffs_tenant_idx ON software_inventory_diffs(tenant_id);
ALTER TABLE software_inventory_diffs ENABLE ROW LEVEL SECURITY;
ALTER TABLE software_inventory_diffs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS software_inventory_diffs_tenant_isolation ON software_inventory_diffs;
CREATE POLICY software_inventory_diffs_tenant_isolation ON software_inventory_diffs
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
