-- コンプライアンスの手順（compliance_workflows）とその実行（compliance_workflow_runs）を
-- テナントごとにする
--
-- 134 で作られたまま tenant_id も方針も無く、/admin/compliance-workflows の読み書きは
-- 条件なしか `WHERE id = $1` だけだった。テナントの admin が他テナントの手順を一覧・
-- 変更・削除・開始でき、実行の一覧・取得・段階を進める・中止も他テナントに届いた。
--
-- ## 既存行の寄せ方
--
-- 手順: 作成者の列が無く、持ち主の手がかりが無い。顧客ごとに 1 台で動かす今の形では
-- 既定テナントのもの（606 / 608 / 609 と同じ）。実行: 親の手順のテナントを写す。
--
-- DEFAULT は付けない。書くのはハンドラだけで、どれも明示的に入れる。書き忘れた
-- INSERT は既定テナントへ黙って入らず、NOT NULL で落ちる。
ALTER TABLE compliance_workflows ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE compliance_workflows
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE compliance_workflows ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_compliance_workflows_tenant ON compliance_workflows(tenant_id, created_at DESC);

ALTER TABLE compliance_workflow_runs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE compliance_workflow_runs r
   SET tenant_id = w.tenant_id
  FROM compliance_workflows w
 WHERE w.id = r.workflow_id
   AND r.tenant_id IS NULL;

ALTER TABLE compliance_workflow_runs ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_workflow_runs_tenant ON compliance_workflow_runs(tenant_id, created_at DESC);

-- WITH CHECK は書かない（USING がそのまま使われる。606 / 608 / 609 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。
ALTER TABLE compliance_workflows ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_workflows FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS compliance_workflows_tenant_isolation ON compliance_workflows;
CREATE POLICY compliance_workflows_tenant_isolation ON compliance_workflows
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE compliance_workflow_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_workflow_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS compliance_workflow_runs_tenant_isolation ON compliance_workflow_runs;
CREATE POLICY compliance_workflow_runs_tenant_isolation ON compliance_workflow_runs
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
