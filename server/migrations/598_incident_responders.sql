-- インシデントの担当レスポンダー（P3-1）。
--
-- インシデント詳細の「レスポンダー」タブは GET・POST・DELETE
-- /incidents/:id/responders を呼んでいたが、サーバに経路も表も無かった。
-- 一覧の取得は 404 を「レスポンダーが割り当てられていません」と表示し、
-- 追加は何も言わずに消えていた。
--
-- 担当者 1 人を表す incidents.assigned_to（PATCH /:id/assign）とは別物で、
-- 役割（リード・アナリスト・オブザーバー）付きの複数人を持つ。
--
-- tenant_id を持たせるのは、incident_comments / incident_notes のように
-- 親を経由しないと持ち主が分からない表を増やさないため（台帳 P1-4 残 6）。
CREATE TABLE IF NOT EXISTS incident_responders (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('Lead', 'Analyst', 'Observer')),
    added_by    TEXT,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (incident_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_incident_responders_incident ON incident_responders(incident_id);
