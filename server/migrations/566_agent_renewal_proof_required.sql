-- 566: 証明書の更新に「いまの鍵を持っている証明」を求める端末の印。
--
-- 一度でも所持証明つきで更新した端末は、以後それ無しの更新を CA 署名口（api）が
-- 断る（internal/store/renewal_proof.go）。古いエージェントは所持証明を送れないので、
-- 全体で一斉に求める（RENEWAL_PROOF=required）前に、対応した端末から順に守る。
-- docs/design/証明書更新の所持証明.md。
--
-- ## agents の列にしない理由（#2094 の Codex の指摘）
--
-- 取り込みサービス（edr_ingest、migration 560）は agents に DELETE と、id・status・
-- cert_issued_at などへの INSERT を持つ（ReleaseAgentCertClaim が自分で作った行を
-- 戻すため）。印を agents の列に置くと、乗っ取られた ingestion は**行を消して同じ ID で
-- 入れ直す**だけで、印を既定値（false）に戻せる。入れ直した行は証明書の期限が NULL
-- なので更新スケジューラに拾われ、新しい更新トークンが出て、所持証明の無い更新が
-- 通る。
--
-- そこで**別の表**に置く。
--   * 外部キーは張らない。ON DELETE CASCADE なら行を消すと印も消え、RESTRICT なら
--     api の正当な端末の削除まで止まる。端末 ID は UUID で使い回されないので、
--     削除された端末の印が残っても害は無い
--   * 書くのは署名口（api）だけ。edr_ingest には何も許さない（DEFAULT PRIVILEGES も
--     持たない）。edr_detect は migration 562 の DEFAULT PRIVILEGES で新しい表に DML が
--     付くので、ここで外す
--   * cmd/ingestion の DB テストが、edr_ingest で行を消して入れ直しても印が残り、
--     所持証明の無い更新が断られることを測る
CREATE TABLE IF NOT EXISTS agent_renewal_proof_required (
    agent_id UUID PRIMARY KEY,
    since    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_detect') THEN
        REVOKE ALL ON agent_renewal_proof_required FROM edr_detect;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_ingest') THEN
        REVOKE ALL ON agent_renewal_proof_required FROM edr_ingest;
    END IF;
END
$$;

-- RLS は張らない。テナントの持ち物ではなく、署名口の判断材料である（テナントの
-- 列が無いので、RLS の契約 TestRLSPoliciesMatchWhatWeRecorded が求める tenant_id の
-- 方針を書けない）。agent_enrollment_token_uses（migration 521）と同じ扱いで、
-- tenant_policy_ratchet_test.go の一覧に理由つきで載せる。守りは権限で行う:
-- edr_ingest・edr_detect は何もできず、画面・API には出さない。
