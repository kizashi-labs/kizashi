-- 保存した検索（siem_queries）・攻撃シミュレーションのシナリオ（bas_scenarios）・
-- その実行の予定（simulation_runs）をテナントごとにする
--
-- 125 / 131 / 158 で作られたまま tenant_id も方針も無く、テナントの admin が他テナントの
-- 検索を一覧・削除、シナリオを一覧・変更・削除、実行を一覧できた。実行の集計も
-- 全テナントを混ぜて数えていた。
--
-- ## 既存行の寄せ方
--
-- siem_queries: 作成者（created_by）のテナントへ。認証済みの利用者から入る値で、要求の
-- 本文からは受け取らない。作成者が分からない行は既定テナントへ（502 と同じ）。
-- bas_scenarios・simulation_runs: 持ち主の手がかりが無い（simulation_runs.started_by は
-- 誰も書いていない）ので既定テナントへ（606 / 608 / 609 と同じ）。
--
-- DEFAULT は付けない。書くのはハンドラだけで、どれも明示的に入れる。書き忘れた
-- INSERT は既定テナントへ黙って入らず、NOT NULL で落ちる。
--
-- ## 触らない表
--
-- simulation_templates は読むだけの共通のひな形。bas_runs（bas_scenarios の子）は
-- 読み書きするコードが無い（BAS の実行は未実装で 501 を返す）。
ALTER TABLE siem_queries ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

-- users は FORCE RLS（455）。BYPASSRLS の無い所有者で流すと、名乗らない結合は 0 行に
-- なって全部が既定テナントへ落ちる。このトランザクションの中だけ名乗る（546 と同じ）。
SELECT set_config('app.tenant_id', 'system', true);
UPDATE siem_queries q
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE q.tenant_id IS NULL
   AND q.created_by = u.id
   AND u.tenant_id IS NOT NULL;

UPDATE siem_queries
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE siem_queries ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_siem_queries_tenant ON siem_queries(tenant_id, created_at DESC);

ALTER TABLE bas_scenarios ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE bas_scenarios
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE bas_scenarios ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_bas_scenarios_tenant ON bas_scenarios(tenant_id, created_at DESC);

ALTER TABLE simulation_runs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE simulation_runs
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE simulation_runs ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sim_runs_tenant ON simulation_runs(tenant_id, created_at DESC);

-- WITH CHECK は書かない（USING がそのまま使われる。606 / 608 / 609 と同じ）。
-- 抜け道は 450 の名乗り（= 'system'）だけ。
ALTER TABLE siem_queries ENABLE ROW LEVEL SECURITY;
ALTER TABLE siem_queries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS siem_queries_tenant_isolation ON siem_queries;
CREATE POLICY siem_queries_tenant_isolation ON siem_queries
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE bas_scenarios ENABLE ROW LEVEL SECURITY;
ALTER TABLE bas_scenarios FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS bas_scenarios_tenant_isolation ON bas_scenarios;
CREATE POLICY bas_scenarios_tenant_isolation ON bas_scenarios
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE simulation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE simulation_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS simulation_runs_tenant_isolation ON simulation_runs;
CREATE POLICY simulation_runs_tenant_isolation ON simulation_runs
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');
