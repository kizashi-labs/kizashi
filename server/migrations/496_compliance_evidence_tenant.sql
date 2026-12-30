-- Migration 496: コンプライアンス証跡にテナントを持たせる
--
-- 126 で作ったまま、compliance_evidence_tasks / compliance_evidence_items には
-- テナント列が無かった。/admin/compliance-evidence はテナントの admin が呼べる
-- （プラットフォーム運用者に限っていない）ので、
--   - 全テナントの収集タスクと証跡（統制の実施記録）が一覧に出た
--   - 他テナントのタスクを書き換え・削除でき、証跡を承認・却下できた
--     —— 監査に出す証跡の状態を、別の会社の管理者が変えられた
--
-- 既存のタスクには、どのテナントのものかを示す手掛かりが無いので既定テナントへ。
-- 証跡はタスクのテナントを継ぐ。

ALTER TABLE compliance_evidence_tasks ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE compliance_evidence_items ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE compliance_evidence_tasks
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

UPDATE compliance_evidence_items i
   SET tenant_id = t.tenant_id
  FROM compliance_evidence_tasks t
 WHERE t.id = i.task_id
   AND i.tenant_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_evidence_tasks_tenant ON compliance_evidence_tasks (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_evidence_items_tenant ON compliance_evidence_items (tenant_id, collected_at DESC);
