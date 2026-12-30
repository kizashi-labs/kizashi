-- agents.tenant_id を NOT NULL にする
--
-- **「持ち主の書かれていない端末」を、作れなくします。** これまでコードには
-- 「agents.tenant_id が NULL の端末は、どのテナントからも見えて操作できる」
-- という例外がありました（テナント分離の無い配備のため、という理屈）。
--
--   - handlers.ensureAgentInCallerTenant（隔離・ライブレスポンス・ロールバック等の門）
--   - handlers.inCallerTenant（quarantine-actions / compliance の一覧・集計・出力）
--   - store.ComplianceScoreStore.ListForTenant / store.QuarantineStore の一覧
--
-- この例外は、NULL の行が 1 本でもあれば**全テナントへ開いた端末**になります。
--
-- ## もう NULL の行は無く、新しく生まれる経路も無い
--
-- - 027 が既存の行を既定テナントへ埋め、244 が列の DEFAULT を既定テナントに
--   して残りも埋めました。agents へ INSERT する経路（enrollment・heartbeat・
--   ingest・Wazuh 同期・seed）はどれも tenant_id を書かないので DEFAULT が入ります
-- - 実測（2026-10-15、検証 EC2 の DB）: `tenant_id IS NULL` は **0 / 10 台**
--
-- それでも列は NULL を許したままでした。`UPDATE agents SET tenant_id = NULL`
-- 一文で、その端末は全テナントのものになります。NOT NULL にして、
-- **例外の前提（NULL の行がある）を DB の側で成り立たなくします。**
-- コード側の例外も同じ PR で外しています。
--
-- ## 順番
--
-- 埋め残しを既定テナントへ → NOT NULL。244 で 0 本のはずですが、
-- 手で NULL にされた行があれば NOT NULL が 23502 で落ちるので先に埋めます
-- （244 と同じ扱い。テナントを持たない端末は、既定テナントのものだった端末です）。

UPDATE agents
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE agents
    ALTER COLUMN tenant_id SET DEFAULT '00000000-0000-0000-0000-000000000001';

ALTER TABLE agents
    ALTER COLUMN tenant_id SET NOT NULL;
