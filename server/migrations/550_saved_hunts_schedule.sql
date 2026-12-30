-- 550_saved_hunts_schedule.sql
--
-- 保存したハント（saved_hunts。ハンティング画面が保存する検索条件）を定期実行する
-- ための列。定期実行（internal/scheduler/hunt_scheduler.go）は params の検索条件を
-- 画面の検索と同じ組み立て（hunting.BuildSearchWhere）で数え、一致があれば
-- アラートにする。
--
-- 以前の定期ハントは別の表 saved_hunt_queries の **SQL 文をそのまま DB に流す**
-- 作りで、scheduled 列が無いため一度も動いていなかった。列を足すだけで動かすと、
-- 利用者の保存した任意の SELECT（テナント境界も、ハントと関係ない表も越える）を
-- サーバが定期実行することになるので、そちらは使わない。

-- tenant_id: 定期実行は**保存したテナントの範囲で**数え、アラートもそのテナントに
-- 書く（Codex の指摘、#1866）。定期実行は api 起動時の全テナントの文脈で動くので、
-- テナントを持たないと、テナント A の保存したハントがテナント B のイベントに
-- 一致し、件数とアラートで B の様子が A に漏れる。既定値は migration 452 と同じ式
-- （名乗ったテナント。名乗りが無い・'system' なら既定テナント）。ハンティング画面
-- からの保存は、要求のテナントを名乗った接続で INSERT されるので、ここで決まる。
ALTER TABLE saved_hunts
    ADD COLUMN IF NOT EXISTS tenant_id UUID NOT NULL DEFAULT
        COALESCE(
            NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
            '00000000-0000-0000-0000-000000000001'::uuid);

-- tenant_id を持つ表は RLS を張る（migration 463 と同じ形。
-- store/tenant_policy_ratchet_test.go が求める）。画面からの読み書きは要求の
-- テナントを名乗った接続で、定期実行の一覧は全テナント（'system'）で、
-- 1 件の実行はそのハントのテナントで行う。
CREATE INDEX IF NOT EXISTS saved_hunts_tenant_idx ON saved_hunts(tenant_id);
ALTER TABLE saved_hunts ENABLE ROW LEVEL SECURITY;
ALTER TABLE saved_hunts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS saved_hunts_tenant_isolation ON saved_hunts;
CREATE POLICY saved_hunts_tenant_isolation ON saved_hunts
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system');

ALTER TABLE saved_hunts
    ADD COLUMN IF NOT EXISTS scheduled         BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS schedule_minutes  INTEGER NOT NULL DEFAULT 60,
    ADD COLUMN IF NOT EXISTS last_scheduled_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_match_count  INTEGER,
    ADD COLUMN IF NOT EXISTS last_error        TEXT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'saved_hunts_schedule_minutes_range') THEN
        ALTER TABLE saved_hunts
            ADD CONSTRAINT saved_hunts_schedule_minutes_range
            CHECK (schedule_minutes BETWEEN 15 AND 1440);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_saved_hunts_scheduled
    ON saved_hunts (last_scheduled_at NULLS FIRST) WHERE scheduled;
