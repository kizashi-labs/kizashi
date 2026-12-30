-- インシデントの外部コミュニケーションの記録（P3-1）。
--
-- インシデント詳細の「コミュニケーション」タブは GET・POST
-- /incidents/:id/comms を呼んでいたが、サーバに経路も表も無かった。
-- 一覧の取得は 404 で「記録がありません」と表示し、記録は何も言わずに消えていた。
--
-- 誰に（宛先）・どの手段で（種別）・何を伝えたか（概要）を残す。
-- 送信はしない。送ったことの記録である。
--
-- tenant_id を持たせるのは incident_responders（598）と同じ理由
-- （親を経由しないと持ち主が分からない表を増やさない。台帳 P1-4 残 6）。
CREATE TABLE IF NOT EXISTS incident_comms (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    type        TEXT NOT NULL CHECK (type IN ('Email', 'Slack', 'Call', 'Other')),
    recipient   TEXT NOT NULL CHECK (length(recipient) BETWEEN 1 AND 500),
    summary     TEXT NOT NULL CHECK (length(summary) BETWEEN 1 AND 10000),
    logged_by   UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_incident_comms_incident ON incident_comms(incident_id, created_at);
