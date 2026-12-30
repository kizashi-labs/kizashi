-- AI トリアージのルール（ai_triage_rules）をテナントごとにする
--
-- 122 で作られたまま tenant_id も方針も無く、コードの注記でも
-- 「platform-wide」とされていた。ところが編集の経路
-- （/admin/ai-triage/rules の作成・変更・削除・有効切替）はテナント内の
-- admin（adminMiddleware）だけで通るので:
--
--	テナント A の admin が作った・変えたルールが、B のトリアージの判定に効く
--	A の admin が B のルールを書き換え・削除・無効化できる
--	一覧と集計（top_rules・last_trained_at）に他社のルール名・条件と、
--	全テナントを合算した match_count が出る
--
-- 台帳 P1-4 の残件で選択肢 (a) 運用者だけ / (b) テナントごと / (c) 両方 を
-- 並べ、利用者が (b) を選んだ（2026-12-18）。
--
-- 手本は 606（patch_deployments）。順番も同じ:
-- 列を足す → 既存行を既定テナントへ → DEFAULT → NOT NULL → 方針。
--
-- ## 既存行の寄せ方
--
-- 持ち主の手がかりが無い（作成者の列も無い）。顧客ごとに 1 台で動かす今の
-- 形では、既存のルールは既定テナントのもの。606 / 604 / 328 と同じく既定
-- テナントへ寄せる。検証 EC2 は 0 行だった（2026-12-18 実測）。
--
-- ## DEFAULT
--
-- 328 と同じ式。ハンドラは明示的にも tenant_id を入れる（DEFAULT だけに
-- 頼ると、テナントを持たない ctx から書いたときに既定テナントへ黙って入るため）。
--
-- ai_triage_results の rule_id は ai_triage_rules(id) を指すが、結果の持ち主は
-- 警報で決まる（P1-4、2026-09-30）。評価が警報のテナントのルールだけを使う
-- ので、結果が他テナントのルールを指すことは以後起きない。
ALTER TABLE ai_triage_rules ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE ai_triage_rules
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE ai_triage_rules
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(current_setting('app.tenant_id', true), '')::uuid,
        '00000000-0000-0000-0000-000000000001'
    );
ALTER TABLE ai_triage_rules ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_ai_triage_rules_tenant ON ai_triage_rules(tenant_id, priority);

-- WITH CHECK は書かない（USING がそのまま WITH CHECK に使われる。463 / 604 / 606 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。
ALTER TABLE ai_triage_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_triage_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ai_triage_rules_tenant_isolation ON ai_triage_rules;
CREATE POLICY ai_triage_rules_tenant_isolation ON ai_triage_rules
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
