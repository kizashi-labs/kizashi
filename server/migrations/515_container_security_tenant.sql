-- Migration 515: コンテナセキュリティ（k8s_security_policies / k8s_policy_violations /
-- container_images / container_runtime_events）にテナントを持たせる（台帳 P1-4 残 6）
--
-- 4 表ともテナント列が無かった。/container-security と /admin/container-security は
-- 全テナントの Kubernetes ポリシー・違反（名前空間・リソース名）、コンテナイメージ
-- （レジストリ・リポジトリ・脆弱性の数）、ランタイムイベント（コンテナ名・Pod・ノード）を
-- 返し、他社のポリシーを書き換え・無効化・削除し、他社の違反を「解決済み」にできた。
-- イメージは (registry, repository, tag) が表全体で一意だったので、同じイメージを
-- 2 社が持てなかった。
--
-- 違反はポリシーから、ランタイムイベントは紐付くアラートから、残りは既定テナントへ寄せる。
-- イメージの一意性はテナントの中に限る。

ALTER TABLE k8s_security_policies    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE k8s_policy_violations    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE container_images         ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE container_runtime_events ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE k8s_security_policies SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE k8s_policy_violations v SET tenant_id = p.tenant_id
  FROM k8s_security_policies p
 WHERE v.policy_id = p.id AND v.tenant_id IS NULL;
UPDATE container_images SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE container_runtime_events e SET tenant_id = a.tenant_id
  FROM alerts a
 WHERE e.alert_id = a.id AND e.tenant_id IS NULL AND a.tenant_id IS NOT NULL;
UPDATE container_runtime_events SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

ALTER TABLE container_images DROP CONSTRAINT IF EXISTS container_images_registry_repository_tag_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_container_images_tenant_ref
    ON container_images (tenant_id, registry, repository, tag);

CREATE INDEX IF NOT EXISTS idx_k8s_security_policies_tenant    ON k8s_security_policies (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_k8s_policy_violations_tenant    ON k8s_policy_violations (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_container_runtime_events_tenant ON container_runtime_events (tenant_id, created_at DESC);
