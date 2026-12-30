-- 582_hunting_campaigns_tenant_hunts.sql
--
-- 脅威ハンティングのキャンペーン（139 の hunting_campaigns）を動かすための足場。
--
-- 139 で表は作られたが、ハンドラは作り物を返し（2026-08-12 実測）、その後 501 に
-- 落としていた。キャンペーンは「複数の保存済みハント（saved_hunts）を 1 つの
-- 調査案件として束ね、担当・状態・期間・結果を持つ」もので、ここでは次を足す:
--
--   1. hunting_campaigns / hunting_campaign_notes をテナントで閉じる
--      （139 の tenant_id は NULL 可で、方針が無かった。notes は列すら無い）
--   2. 束ねたハントの連結表 hunting_campaign_hunts。実行の結果（一致件数・
--      一致した端末数・失敗の理由）をハントごとに持つ
--
-- ★**失敗は 0 件として書かない。** 実行に失敗したハントは last_hit_count を
-- NULL のままにして last_error に理由を書く（台帳 P4-23 の作法）。

-- ─── 1. hunting_campaigns をテナントで閉じる ─────────────────────────────────
-- 既存の行（139 以後に作り物が書いた可能性がある）でテナントの無いものは既定
-- テナントへ寄せる。単一テナント配備ではそれが唯一のテナント。
UPDATE hunting_campaigns
   SET tenant_id = '00000000-0000-0000-0000-000000000001'::uuid
 WHERE tenant_id IS NULL;

-- 既定値は migration 452 / 550 と同じ式（名乗ったテナント。名乗りが無い・
-- 'system' なら既定テナント）。store は tenant_id を明示して書くので、既定値は
-- 書き忘れの受け皿。
ALTER TABLE hunting_campaigns
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
        '00000000-0000-0000-0000-000000000001'::uuid),
    ALTER COLUMN tenant_id SET NOT NULL,
    ADD COLUMN IF NOT EXISTS last_run_at TIMESTAMPTZ;

ALTER TABLE hunting_campaigns ENABLE ROW LEVEL SECURITY;
ALTER TABLE hunting_campaigns FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS hunting_campaigns_tenant_isolation ON hunting_campaigns;
CREATE POLICY hunting_campaigns_tenant_isolation ON hunting_campaigns
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

-- ─── 2. hunting_campaign_notes にテナントを持たせる ──────────────────────────
ALTER TABLE hunting_campaign_notes
    ADD COLUMN IF NOT EXISTS tenant_id UUID;

UPDATE hunting_campaign_notes n
   SET tenant_id = c.tenant_id
  FROM hunting_campaigns c
 WHERE n.campaign_id = c.id AND n.tenant_id IS NULL;

-- キャンペーンを持たないメモ（campaign_id が NULL）は読み手がいないので消す。
DELETE FROM hunting_campaign_notes WHERE tenant_id IS NULL;

ALTER TABLE hunting_campaign_notes
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
        '00000000-0000-0000-0000-000000000001'::uuid),
    ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_hunting_campaign_notes_campaign
    ON hunting_campaign_notes(campaign_id, created_at);
CREATE INDEX IF NOT EXISTS idx_hunting_campaign_notes_tenant
    ON hunting_campaign_notes(tenant_id);

ALTER TABLE hunting_campaign_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE hunting_campaign_notes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS hunting_campaign_notes_tenant_isolation ON hunting_campaign_notes;
CREATE POLICY hunting_campaign_notes_tenant_isolation ON hunting_campaign_notes
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

-- ─── 3. 束ねたハント ─────────────────────────────────────────────────────────
-- 保存したハントを消すと、キャンペーンからも外れる（ON DELETE CASCADE）。
-- 結果の列は「最後に走らせたとき」の値。NULL は「まだ走らせていない」か
-- 「走らせたが失敗した」（そのときは last_error がある）で、0 件とは別。
CREATE TABLE IF NOT EXISTS hunting_campaign_hunts (
    campaign_id     UUID NOT NULL REFERENCES hunting_campaigns(id) ON DELETE CASCADE,
    saved_hunt_id   UUID NOT NULL REFERENCES saved_hunts(id) ON DELETE CASCADE,
    tenant_id       UUID NOT NULL DEFAULT COALESCE(
        NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
        '00000000-0000-0000-0000-000000000001'::uuid),
    position        INTEGER NOT NULL DEFAULT 0,
    added_by        VARCHAR(255) NOT NULL DEFAULT '',
    added_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_run_at     TIMESTAMPTZ,
    last_window_from TIMESTAMPTZ,
    last_window_to   TIMESTAMPTZ,
    last_hit_count  INTEGER,
    last_host_count INTEGER,
    last_error      TEXT,
    PRIMARY KEY (campaign_id, saved_hunt_id)
);

CREATE INDEX IF NOT EXISTS idx_hunting_campaign_hunts_tenant
    ON hunting_campaign_hunts(tenant_id);
CREATE INDEX IF NOT EXISTS idx_hunting_campaign_hunts_hunt
    ON hunting_campaign_hunts(saved_hunt_id);

ALTER TABLE hunting_campaign_hunts ENABLE ROW LEVEL SECURITY;
ALTER TABLE hunting_campaign_hunts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS hunting_campaign_hunts_tenant_isolation ON hunting_campaign_hunts;
CREATE POLICY hunting_campaign_hunts_tenant_isolation ON hunting_campaign_hunts
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
