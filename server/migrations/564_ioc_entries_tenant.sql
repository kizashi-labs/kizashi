-- 564: IOC をテナントごとに持てるようにする（段階 1。docs/design/テナントごとの検知ルールとIOC設計.md）。
--
-- tenant_id が NULL の行は **全テナント共有**（運用者・脅威フィードが入れたもの）。
-- 既存の行はすべて NULL のまま —— 今まで全テナントに効いていたので、意味を変えない。
-- テナントの行はそのテナントの端末の照合にだけ使う（照合は「共有 ∪ 端末のテナント」）。
--
-- 一意は (tenant_id, type, value) で、NULL 同士も重複として扱う（NULLS NOT DISTINCT、
-- PostgreSQL 15 以上）。共有の (ip, 1.2.3.4) が 2 行にならず、テナント A が同じ値を
-- 自分の行として持つことはできる。`ON CONFLICT (tenant_id, type, value)` がこの索引を拾う
-- （古い `ON CONFLICT (type, value)` は制約が無くなるので落ちる —— 同じ変更で揃えた）。
ALTER TABLE ioc_entries
    ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE;

ALTER TABLE ioc_entries DROP CONSTRAINT IF EXISTS ioc_entries_type_value_key;

CREATE UNIQUE INDEX IF NOT EXISTS ioc_entries_tenant_type_value_key
    ON ioc_entries (tenant_id, type, value) NULLS NOT DISTINCT;

CREATE INDEX IF NOT EXISTS idx_ioc_entries_tenant
    ON ioc_entries (tenant_id) WHERE tenant_id IS NOT NULL;

-- 読めるのは「共有 ∪ 自テナント」。名乗り（'system'。検知エンジン・背景の仕事）は全部。
-- テナント未設定の接続は共有だけ（テナントの行は見えない）—— 抜け道ではない。
-- 書き込みも同じ式で縛る（テナント X は X の行か共有の行にしか触れない）。共有の行を
-- 書けるのが運用者だけであることは API が決める（platformOperatorMiddleware）。
ALTER TABLE ioc_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE ioc_entries FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS ioc_entries_tenant_isolation ON ioc_entries;
CREATE POLICY ioc_entries_tenant_isolation ON ioc_entries
    USING (tenant_id IS NULL
           OR tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
