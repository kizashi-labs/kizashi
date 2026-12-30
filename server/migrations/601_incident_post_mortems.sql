-- インシデントの事後検証（ポストモーテム）（P3-1）。
--
-- インシデント詳細の「ポストモーテム」タブは GET /incidents/:id/post-mortem と、
-- 保存に POST（初回）/ PUT（2 回目以降）を呼んでいたが、サーバに経路も表も無かった。
-- 読み出しは 404 で空のフォームを出し、保存は何も言わずに消えていた。
--
-- インシデント 1 件につき 1 通（incident_id で一意）。保存は PUT 1 本の upsert。
-- action_items はフォームの行（id・text・done）をそのまま JSON で持つ。
--
-- tenant_id を持たせるのは incident_responders（598）と同じ理由。
CREATE TABLE IF NOT EXISTS incident_post_mortems (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL,
    incident_id      UUID NOT NULL UNIQUE REFERENCES incidents(id) ON DELETE CASCADE,
    root_cause       TEXT NOT NULL DEFAULT '',
    affected_systems TEXT NOT NULL DEFAULT '',
    affected_users   TEXT NOT NULL DEFAULT '',
    duration_minutes INT  NOT NULL DEFAULT 0 CHECK (duration_minutes >= 0),
    lessons_learned  TEXT NOT NULL DEFAULT '',
    action_items     JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(action_items) = 'array'),
    updated_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS incident_post_mortems_tenant_idx ON incident_post_mortems(tenant_id);

-- RLS（463 / 583 と同じ形）。store は WHERE tenant_id で絞っているが、それは
-- 書き手の注意で、表そのものが守る形にしておく。598・599 は方針なしで入り、
-- `TestNoNewTenantScopedTableEscapesRLS` に止められて 602 で足した。
-- 保存の upsert（ON CONFLICT DO UPDATE）は、ぶつかった行が他テナントのものなら
-- 方針で見えず、黙って上書きせずにエラーになる。
ALTER TABLE incident_post_mortems ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_post_mortems FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS incident_post_mortems_tenant_isolation ON incident_post_mortems;
CREATE POLICY incident_post_mortems_tenant_isolation ON incident_post_mortems
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
