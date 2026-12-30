-- 466: mobile_devices にテナントを持たせる（負債 P4-15 / 方針 A-1）
--
-- 背景:
--   /api/v1/ingest/mobile-{verdict,apps,network} の 3 経路は端末から直接来るので
--   JWT を持たない。`?token=` は WAZUH_INGEST_TOKEN ——「配備全体で 1 本」の共有
--   秘密で、正しい配備宛かは分かるが、どのテナント宛かは原理的に分からない。
--   その結果 3 経路は alerts を全テナント権限で書いていた。
--
-- 方針 A-1（発行者の所属テナントを端末のテナントとする）:
--   テナントを決められるのは登録の瞬間だけなので、そこで確定して端末行に保存し、
--   取り込み時は device_id から引く。単一組織運用なので「発行者の所属」と
--   「発行者の意思」は必ず一致し、発行画面に選択欄を足す必要はない。
--
-- 既定値は 452 と同じ式にする。JWT 認証された管理者経路（手動登録 /
-- Android AMAPI 同期）は接続が app.tenant_id を名乗っているため、列を省略
-- するだけで正しいテナントが入る。SystemAccess 経路（'system' を名乗る）と
-- 名乗らない接続は既定テナントに落ちる。

ALTER TABLE mobile_devices
    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

ALTER TABLE mobile_devices ALTER COLUMN tenant_id SET DEFAULT
    COALESCE(
        NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
        '00000000-0000-0000-0000-000000000001'::uuid);

-- 既存端末は登録時の紐づけを記録してこなかったため、事後にテナントを確定でき
-- ない。単一組織運用では既定テナントが常に正解なので、そこへ寄せる。
UPDATE mobile_devices
   SET tenant_id = '00000000-0000-0000-0000-000000000001'::uuid
 WHERE tenant_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_mobile_devices_tenant
    ON mobile_devices(tenant_id);

-- 取り込み口は device_id で引くので、その組み合わせを覆う。
CREATE INDEX IF NOT EXISTS idx_mobile_devices_device_tenant
    ON mobile_devices(device_id, tenant_id);

-- ── RLS ───────────────────────────────────────────────────────────────
-- tenant_id を持たせた以上、塞がないと「テナント列はあるのに全テナントから
-- 読める」表になる（internal/store/tenant_policy_ratchet_test.go が検出する）。
--
-- 塞ぐ前に、テナントを名乗らない経路を洗い出して `system` を名乗らせた:
--
--   * 定期スキャナ（mobile_compliance_scanner）
--     → cmd/api/main.go が root ctx に WithSystemAccess を張っており、
--       WireCommercial 経由で届いていた。**変更不要**
--   * MDM 登録 6 経路（/mdm/enroll/*, /mdm/ios/checkin, /mdm/ios/server）
--     → JWT を持たない。SystemAccessMiddleware を張った（同 PR）。
--       **張らないと登録の INSERT が 42501 で拒まれ、iOS 登録が丸ごと通らない**
--   * 取り込み 3 経路 → #949 で既に張ってある
--   * それ以外（管理画面の一覧 / 手動登録 / AMAPI 同期 / internal/mdm）
--     → すべて JWT 経路で、接続が app.tenant_id を名乗っている
--
-- WITH CHECK は書かない。書かないと USING がそのまま WITH CHECK になる
-- （PostgreSQL の既定）ので INSERT / UPDATE も同じ条件で絞られる。別に書くと
-- 2 つの条件がずれたときに「読めない行が書ける」（463 と同じ判断）。
ALTER TABLE mobile_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE mobile_devices FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS mobile_devices_tenant_isolation ON mobile_devices;
CREATE POLICY mobile_devices_tenant_isolation ON mobile_devices
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
