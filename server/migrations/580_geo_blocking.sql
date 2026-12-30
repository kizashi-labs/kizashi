-- Migration 580: 接続元の国による管理画面・REST の遮断（ジオブロッキング）（台帳 P3-1）
--
-- `/admin/geo-blocking` の画面は 5 本の経路を呼んでいたが、サーバには 1 本も
-- 無かった（frontend_route_gaps.txt）。保存は毎回失敗し、「遮断⇔許可」の切り替えと
-- 例外の追加は画面の中だけで変わっていた。
--
-- ★**4 表ともテナント列を持たない。** 遮断はログインの前（`/api/v1/auth/login`）で
-- 判定するので、その時点では誰のテナントかが決まっていない。配備に 1 つの設定で、
-- 書けるのはプラットフォーム運用者だけ（platformOperatorMiddleware）。
-- seat_usage_daily（551）と同じ理由で、テナントで分けると持っていない精度を捏造する。
--
-- ★**端末の経路は対象にしない。** 遮断を掛けるのは利用者の経路（`/api/v1/auth/*`・
-- 認証済みの `protected`・`/ws*`）だけで、端末の REST（`/api/v1/agents/:id/*` など）と
-- ingestion（9091）は通す。海外にある端末を切らないため。

CREATE TABLE IF NOT EXISTS geo_blocking_config (
    id         SMALLINT    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled    BOOLEAN     NOT NULL DEFAULT FALSE,
    -- FALSE は「記録だけ」。遮断に当たる接続を geo_blocking_events に残すが通す。
    -- 最初から遮断にすると、国の引き当てや前段の IP の渡し方が崩れていたときに
    -- 全員が締め出される。記録で確かめてから切り替える。
    enforce    BOOLEAN     NOT NULL DEFAULT FALSE,
    mode       TEXT        NOT NULL DEFAULT 'block_listed'
                           CHECK (mode IN ('block_listed', 'allow_listed')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by TEXT        NOT NULL DEFAULT ''
);
INSERT INTO geo_blocking_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS geo_blocking_countries (
    id           TEXT        PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    country_code TEXT        NOT NULL UNIQUE CHECK (country_code ~ '^[A-Z]{2}$'),
    action       TEXT        NOT NULL CHECK (action IN ('block', 'allow')),
    added_by     TEXT        NOT NULL DEFAULT '',
    added_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 例外は国の判定より先に見る。always_allow は国に関係なく通し、always_block は
-- 国に関係なく止める（記録だけのときは記録する）。
CREATE TABLE IF NOT EXISTS geo_blocking_exceptions (
    id          TEXT        PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    cidr        CIDR        NOT NULL UNIQUE,
    description TEXT        NOT NULL DEFAULT '',
    bypass_type TEXT        NOT NULL CHECK (bypass_type IN ('always_allow', 'always_block')),
    added_by    TEXT        NOT NULL DEFAULT '',
    added_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ
);

-- 遮断に当たった接続（記録だけのときも）。api が 30 日より古い行を消す。
CREATE TABLE IF NOT EXISTS geo_blocking_events (
    id           BIGSERIAL   PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip           TEXT        NOT NULL,
    country_code TEXT        NOT NULL DEFAULT '',
    path         TEXT        NOT NULL DEFAULT '',
    user_agent   TEXT        NOT NULL DEFAULT '',
    enforced     BOOLEAN     NOT NULL,
    reason       TEXT        NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_geo_blocking_events_occurred
    ON geo_blocking_events (occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_geo_blocking_events_country
    ON geo_blocking_events (country_code, occurred_at DESC);
