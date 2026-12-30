-- 583_custom_fields.sql
--
-- カスタムフィールド（/admin/custom-fields）の定義と値。
--
-- 画面は定義を管理する 8 本を呼んでいたが、サーバには経路も表も無く、保存は毎回
-- 失敗していた。**定義だけを作ると「保存できて、どこにも効かない」画面になる**
-- ので、値の置き場（custom_field_values）も一緒に作り、アラート詳細と端末詳細で
-- 入力・表示する（台帳 P3-1）。
--
--   custom_field_definitions  どの対象（alert / endpoint）にどんな項目を持たせるか
--   custom_field_values       項目ごと・対象ごとの値（1 行 = 1 項目 × 1 対象）
--
-- 値は文字列で持ち、型（数値・真偽値・選択肢・日付）は書くときに store が検査する。
-- 定義を消すと値も消える（ON DELETE CASCADE。画面の確認文もそう言っている）。
-- 型・対象・項目名は作った後に変えない（store が断る）。変えると、既に入っている
-- 値が新しい型として読めなくなるため。

CREATE TABLE IF NOT EXISTS custom_field_definitions (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL DEFAULT COALESCE(
        NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
        '00000000-0000-0000-0000-000000000001'::uuid),
    entity_type   TEXT NOT NULL CHECK (entity_type IN ('alert', 'endpoint')),
    field_name    TEXT NOT NULL CHECK (field_name ~ '^[a-z_][a-z0-9_]{0,62}$'),
    display_name  TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 100),
    field_type    TEXT NOT NULL CHECK (field_type IN ('text', 'number', 'boolean', 'select', 'date')),
    required      BOOLEAN NOT NULL DEFAULT FALSE,
    default_value TEXT,
    options       JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    display_order INTEGER NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, entity_type, field_name)
);

CREATE INDEX IF NOT EXISTS idx_custom_field_definitions_tenant
    ON custom_field_definitions(tenant_id, entity_type, display_order);

ALTER TABLE custom_field_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_field_definitions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS custom_field_definitions_tenant_isolation ON custom_field_definitions;
CREATE POLICY custom_field_definitions_tenant_isolation ON custom_field_definitions
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

-- entity_id は alerts.id / agents.id。外部キーは張らない（対象が 2 つの表に
-- 分かれるため）。対象がテナントにあることは store が書く前に確かめる。
CREATE TABLE IF NOT EXISTS custom_field_values (
    field_id    UUID NOT NULL REFERENCES custom_field_definitions(id) ON DELETE CASCADE,
    entity_id   TEXT NOT NULL,
    tenant_id   UUID NOT NULL DEFAULT COALESCE(
        NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
        '00000000-0000-0000-0000-000000000001'::uuid),
    value       TEXT NOT NULL,
    updated_by  TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (field_id, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_custom_field_values_entity
    ON custom_field_values(tenant_id, entity_id);

ALTER TABLE custom_field_values ENABLE ROW LEVEL SECURITY;
ALTER TABLE custom_field_values FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS custom_field_values_tenant_isolation ON custom_field_values;
CREATE POLICY custom_field_values_tenant_isolation ON custom_field_values
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
