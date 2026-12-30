-- Migration 579: おとり・無線/IoT・コンテナワークロード・SOC 当番の 8 表にテナントを
-- 持たせる（台帳 P1-4 残）
--
-- deception_traps / deception_events / deception_assets / wireless_networks /
-- iot_devices / container_workloads / container_events / soc_shifts は、どれも
-- 表ごとテナント列が無く、handler も絞っていなかった。テナントの利用者が:
--   /admin/deception/*   全テナントの罠・おとり資産・発火イベント（端末名・プロセス・
--                        利用者名・IP）を読み、他社の罠を書き換え・削除・模擬発火できた
--   /wireless/*          全テナントの無線網と IoT 機器を読み、他社の網を「許可済み」にし、
--                        機器を書き換えられた（bssid / mac が表全体で一意だったので、
--                        同じ機器を 2 社が持てず、後から登録した側が前の会社の行を上書きした）
--   /containers/*        全テナントのワークロードとイベントを読み、同期の投入口で
--                        他社のワークロードを上書きできた
--   /soc/shifts/*        全テナントの当番（担当者の名前・メール・引き継ぎメモ）を読み、
--                        他社の当番を終了させ、メモを書き換えられた
-- /wireless・/containers・/soc/shifts はログインしていれば誰でも呼べる。
--
-- 子の表は親から（イベントは罠・資産・ワークロードから）、当番は責任者の利用者から、
-- 残りは既定テナントへ寄せる。一意性はテナントの中に限る。

ALTER TABLE deception_traps     ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE deception_assets    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE deception_events    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE wireless_networks   ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE iot_devices         ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE container_workloads ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE container_events    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE soc_shifts          ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

-- 親を持たない表は既定テナントへ。
UPDATE deception_traps SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE deception_assets SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE wireless_networks SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE iot_devices SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');
UPDATE container_workloads SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

-- 子の表は親から継ぐ。
UPDATE deception_events e SET tenant_id = t.tenant_id
  FROM deception_traps t
 WHERE e.trap_id = t.id AND e.tenant_id IS NULL;
UPDATE deception_events e SET tenant_id = a.tenant_id
  FROM deception_assets a
 WHERE e.asset_id = a.id AND e.tenant_id IS NULL;
UPDATE container_events e SET tenant_id = w.tenant_id
  FROM container_workloads w
 WHERE e.workload_id = w.id AND e.tenant_id IS NULL;

-- 当番は責任者の利用者のテナント。責任者がいなければ既定テナント。
UPDATE soc_shifts s SET tenant_id = u.tenant_id
  FROM users u
 WHERE s.lead_analyst_id = u.id AND s.tenant_id IS NULL AND u.tenant_id IS NOT NULL;
UPDATE soc_shifts SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL
   AND EXISTS (SELECT 1 FROM tenants WHERE id = '00000000-0000-0000-0000-000000000001');

-- 一意性はテナントの中に限る。handler の ON CONFLICT もこの組で当てる。
ALTER TABLE wireless_networks   DROP CONSTRAINT IF EXISTS wireless_networks_bssid_key;
ALTER TABLE iot_devices         DROP CONSTRAINT IF EXISTS iot_devices_mac_address_key;
ALTER TABLE container_workloads DROP CONSTRAINT IF EXISTS container_workloads_cluster_name_namespace_workload_name_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_wireless_networks_tenant_bssid
    ON wireless_networks (tenant_id, bssid);
CREATE UNIQUE INDEX IF NOT EXISTS uq_iot_devices_tenant_mac
    ON iot_devices (tenant_id, mac_address);
CREATE UNIQUE INDEX IF NOT EXISTS uq_container_workloads_tenant_ref
    ON container_workloads (tenant_id, cluster_name, namespace, workload_name);

CREATE INDEX IF NOT EXISTS idx_deception_traps_tenant  ON deception_traps (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deception_assets_tenant ON deception_assets (tenant_id);
CREATE INDEX IF NOT EXISTS idx_deception_events_tenant ON deception_events (tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_container_events_tenant ON container_events (tenant_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_soc_shifts_tenant       ON soc_shifts (tenant_id, start_time DESC);
