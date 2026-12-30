-- incident_responders（598）と incident_comms（599）に RLS を与える
--
-- どちらも tenant_id を持つのに方針が無く、`edr_app` で繋いだ api からは
-- **どのテナントの行も読める**状態だった（store は WHERE tenant_id で絞って
-- いるが、それは書き手の注意で、表は何も守っていない）。
-- `TestNoNewTenantScopedTableEscapesRLS` が incident_responders で赤になって
-- 見つかった（#2474 由来。incident_comms は #2480 で同じ形のまま入った）。
--
-- 598・599 を書き換えずに新しい番号で足すのは、598 が検証 EC2 で既に
-- 適用済みだから（schema_migrations に名前が記録されており、書き換えても
-- 二度と流れない）。
--
-- 形は 463 / 583 と同じ。ENABLE + FORCE（所有者にも効かせる）で、抜け道は
-- 450 の名乗り（= 'system'）だけ。tenant_id は両表とも作った時から NOT NULL
-- なので、列を足す・埋める手順は要らない。

ALTER TABLE incident_responders ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_responders FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS incident_responders_tenant_isolation ON incident_responders;
CREATE POLICY incident_responders_tenant_isolation ON incident_responders
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE incident_comms ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_comms FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS incident_comms_tenant_isolation ON incident_comms;
CREATE POLICY incident_comms_tenant_isolation ON incident_comms
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
