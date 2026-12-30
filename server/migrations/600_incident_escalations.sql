-- インシデントのエスカレーションの記録（P3-1）。
--
-- インシデント詳細の「エスカレーション」タブは GET・POST
-- /incidents/:id/escalations を呼んでいたが、サーバに経路も表も無かった。
-- 一覧の取得は 404 で「履歴がありません」と表示し、エスカレーションは
-- 何も言わずに消えていた。
--
-- 誰が・誰へ・どの緊急度で・なぜ上げたかを残す。**相手への通知はしない**
-- （利用者宛ての通知の仕組みがサーバに無い）。画面もそう書く。
--
-- tenant_id を持たせるのは incident_responders（598）と同じ理由。
--
-- escalated_to は ON DELETE SET NULL。上げた先の利用者を完全に削除しても、
-- インシデントの経緯（いつ・誰が・なぜ上げたか）は消さない。CASCADE だと
-- 削除した人宛ての記録がまとめて消える。名前は消えるので、一覧は「削除された利用者」と出す。
CREATE TABLE IF NOT EXISTS incident_escalations (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID NOT NULL,
    incident_id    UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    escalated_by   UUID,
    escalated_to   UUID REFERENCES users(id) ON DELETE SET NULL,
    urgency        TEXT NOT NULL CHECK (urgency IN ('low', 'medium', 'high', 'critical')),
    reason         TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 10000),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_incident_escalations_incident ON incident_escalations(incident_id, created_at);

-- RLS（463 / 583 と同じ形）。store は WHERE tenant_id で絞っているが、それは
-- 書き手の注意で、表そのものが守る形にしておく。598・599 は方針なしで入り、
-- `TestNoNewTenantScopedTableEscapesRLS` に止められて 602 で足した。
ALTER TABLE incident_escalations ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_escalations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS incident_escalations_tenant_isolation ON incident_escalations;
CREATE POLICY incident_escalations_tenant_isolation ON incident_escalations
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
