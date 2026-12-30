-- soar_configs（Jira / ServiceNow の起票設定）に tenant_id と RLS を与える
--
-- 603 で書いたが、開いていた #2507（603_agents_rule_bundle_version）と番号が
-- 重なったので 604 にした。こちらはどこにも適用されていなかった。
--
-- 035 で作られたまま、027 のマルチテナント化からも 450/451 の RLS からも
-- 漏れていた。tenant_id 列も方針も無く、読み書きは全部 `WHERE id = $1` だけ:
--
--	テナント A の管理者が、B の起票設定（URL・API トークン入り）を一覧・変更・削除できる
--	テナント A の手動起票が、B の設定（B の Jira）を名指しで使える
--	インシデントの自動起票は、作った人のテナントに関係なく auto_create の
--	設定を**全部**使う —— A のインシデントの題名と説明が B の Jira に起票される
--
-- 手本は 463（endpoint_software）。順番も同じ:
-- 列を足す → 既存行を既定テナントへ → DEFAULT → NOT NULL → 方針。
--
-- ## 既存行を既定テナントへ寄せる理由
--
-- 既存の行には持ち主の手がかりが無い（作った人も記録していない）。
-- 顧客ごとに 1 台で動かす今の形では、既存の設定は既定テナントのもの。
-- 328（alerts / incidents）と同じ寄せ方をする。
--
-- ## DEFAULT
--
-- 328 と同じ式。要求のテナント（app.tenant_id）で入る。ハンドラは
-- 明示的にも tenant_id を入れる（DEFAULT だけに頼ると、テナントを持たない
-- ctx から書いたときに既定テナントへ黙って入るため）。
ALTER TABLE soar_configs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE soar_configs
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE soar_configs
    ALTER COLUMN tenant_id SET DEFAULT COALESCE(
        NULLIF(current_setting('app.tenant_id', true), '')::uuid,
        '00000000-0000-0000-0000-000000000001'
    );
ALTER TABLE soar_configs ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_soar_configs_tenant ON soar_configs(tenant_id);

-- WITH CHECK は書かない（USING がそのまま WITH CHECK に使われる。463 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。
ALTER TABLE soar_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE soar_configs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS soar_configs_tenant_isolation ON soar_configs;
CREATE POLICY soar_configs_tenant_isolation ON soar_configs
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
