-- Migration 495: agent_groups にテナントを持たせる（台帳 P1-4）
--
-- 001 で作ったまま、グループにはテナントが無かった。そのため
--   - グループ一覧は全テナントのグループを返した
--   - ポリシーの割り当て（PUT /groups/:id/policy）は、グループに入っている
--     全テナントの端末へ、監視モジュールの有効／無効を含む設定を送った
--   - グループ名は全テナントで一意で、別のテナントと同じ名前を付けられなかった
--
-- 既存の行は、所属端末のテナント（複数あれば最も多いもの）で埋める。
-- 所属端末が無ければ既定テナント。埋めた後、グループと違うテナントの端末は
-- グループから外す —— その所属は、他テナントのグループに入っていたという
-- 誤りでしかない（外すとその端末は既定のポリシーに戻る）。

ALTER TABLE agent_groups ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE agent_groups g
   SET tenant_id = (
       SELECT a.tenant_id FROM agents a
        WHERE a.group_id = g.id AND a.tenant_id IS NOT NULL
        GROUP BY a.tenant_id
        ORDER BY COUNT(*) DESC, a.tenant_id
        LIMIT 1)
 WHERE g.tenant_id IS NULL;

UPDATE agent_groups
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

UPDATE agents a
   SET group_id = NULL
  FROM agent_groups g
 WHERE a.group_id = g.id
   AND a.tenant_id IS NOT NULL
   AND g.tenant_id IS NOT NULL
   AND a.tenant_id <> g.tenant_id;

-- 名前の一意性はテナントの中で見る。
ALTER TABLE agent_groups DROP CONSTRAINT IF EXISTS agent_groups_name_key;
CREATE UNIQUE INDEX IF NOT EXISTS agent_groups_tenant_name_key ON agent_groups (tenant_id, name);
CREATE INDEX IF NOT EXISTS idx_agent_groups_tenant ON agent_groups (tenant_id);
