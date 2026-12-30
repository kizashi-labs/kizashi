-- ネットワークトポロジーの節（network_topology_nodes）と辺（network_topology_edges）に
-- tenant_id と RLS を与える
--
-- 164 で作られたまま、027 のマルチテナント化からも 450/451 の RLS からも
-- 漏れていた。tenant_id 列も方針も無く、/admin/network-topology と /stats は
-- 全テナントの節と辺をそのまま返していた（他社の端末名・IP・OS・部署・重要度と、
-- どの端末がどこへ何バイト送ったか）。
--
-- 606（パッチ配布）は別の PR で同時に開いている。番号は radar で避けた。
--
-- 手本は 604 / 463。順番も同じ: 列を足す → 既存行を寄せる → DEFAULT → NOT NULL → 方針。
--
-- ## 既存行の寄せ方
--
-- 節: 端末に結び付いた節（agent_id あり）は端末のテナントを写す。結び付いて
-- いない節（ルータ・FW など）は手がかりが無いので既定テナントへ（604 / 328 と同じ）。
-- 辺: 始点の節のテナントを写す。始点が無い辺は終点、どちらも無ければ既定テナント。
--
-- 2026-12-17 の時点で、この 2 表に書くコードはリポジトリに無い（読むのは
-- network_topology_handler.go だけ）。DEFAULT は 328 と同じ式。
ALTER TABLE network_topology_nodes ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE network_topology_nodes n
   SET tenant_id = a.tenant_id
  FROM agents a
 WHERE a.id = n.agent_id
   AND n.tenant_id IS NULL
   AND a.tenant_id IS NOT NULL;

UPDATE network_topology_nodes
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE network_topology_nodes
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(current_setting('app.tenant_id', true), '')::uuid,
        '00000000-0000-0000-0000-000000000001'
    );
ALTER TABLE network_topology_nodes ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_topo_nodes_tenant ON network_topology_nodes(tenant_id);

ALTER TABLE network_topology_edges ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE network_topology_edges e
   SET tenant_id = COALESCE(
         (SELECT n.tenant_id FROM network_topology_nodes n WHERE n.id = e.source_node_id),
         (SELECT n.tenant_id FROM network_topology_nodes n WHERE n.id = e.target_node_id),
         '00000000-0000-0000-0000-000000000001')
 WHERE e.tenant_id IS NULL;

ALTER TABLE network_topology_edges
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(current_setting('app.tenant_id', true), '')::uuid,
        '00000000-0000-0000-0000-000000000001'
    );
ALTER TABLE network_topology_edges ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_topo_edges_tenant ON network_topology_edges(tenant_id);

-- WITH CHECK は書かない（USING がそのまま WITH CHECK に使われる。463 / 604 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。
ALTER TABLE network_topology_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_topology_nodes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS network_topology_nodes_tenant_isolation ON network_topology_nodes;
CREATE POLICY network_topology_nodes_tenant_isolation ON network_topology_nodes
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE network_topology_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_topology_edges FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS network_topology_edges_tenant_isolation ON network_topology_edges;
CREATE POLICY network_topology_edges_tenant_isolation ON network_topology_edges
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
