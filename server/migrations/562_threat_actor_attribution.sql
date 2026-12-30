-- 脅威アクターの帰属信頼度・インフラ・関連アクターの置き場所。
--
-- 画面（脅威アクター）はこの 3 つを出す作りだったが、threat_actors に列が無く、
-- API も返していなかった（画面はモックの値を前提にしていた）。
--
--   attribution_confidence  0〜100。NULL は「未記録」（0 =「確度なし」と区別する）。
--                           STIX の SDO の confidence、または手入力。
--   threat_actor_infrastructure  アクターが使う C2 などの基盤。kind ごとに 1 行。
--                           STIX の infrastructure SDO（consists-of の先の
--                           domain-name / ipv4-addr / ipv6-addr、located-at の先の
--                           location）と、アクターが直接 uses する SCO から埋める。
--   threat_actor_relations  アクター同士の関係（STIX の relationship_type をそのまま
--                           持つ: attributed-to / related-to / derived-from など）。
--
-- threat_actors と同じく全テナント共通のインテリ（tenant_id を持たない）。
ALTER TABLE threat_actors
    ADD COLUMN IF NOT EXISTS attribution_confidence SMALLINT
        CHECK (attribution_confidence BETWEEN 0 AND 100);

CREATE TABLE IF NOT EXISTS threat_actor_infrastructure (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id   UUID NOT NULL REFERENCES threat_actors(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('domain', 'ip', 'hosting_provider', 'geolocation')),
    value      TEXT NOT NULL CHECK (value <> ''),
    source     TEXT NOT NULL DEFAULT 'manual',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (actor_id, kind, value)
);

CREATE TABLE IF NOT EXISTS threat_actor_relations (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id         UUID NOT NULL REFERENCES threat_actors(id) ON DELETE CASCADE,
    related_actor_id UUID NOT NULL REFERENCES threat_actors(id) ON DELETE CASCADE,
    relationship     TEXT NOT NULL CHECK (relationship <> ''),
    source           TEXT NOT NULL DEFAULT 'manual',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (actor_id <> related_actor_id),
    UNIQUE (actor_id, related_actor_id, relationship)
);
CREATE INDEX IF NOT EXISTS idx_threat_actor_relations_related ON threat_actor_relations(related_actor_id);
