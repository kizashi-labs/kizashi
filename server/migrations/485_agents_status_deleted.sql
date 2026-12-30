-- 485: agents.status に 'deleted' を許可する
--
-- `internal/license.Manager.GetUsage` は最初から
-- `SELECT COUNT(*) FROM agents WHERE status != 'deleted'` で使用台数を
-- 数えていましたが、**status の CHECK 制約に 'deleted' が無いため、
-- この除外は一度も効いたことがありません。** 台帳から端末を外す手段が
-- hard DELETE しか無く、agents を参照する 23 本の外部キーが軒並み
-- ON DELETE CASCADE なので、端末を 1 台消すとその端末のアラート・
-- 脆弱性・隔離ファイルの履歴が同時に消えていました。
--
-- 'deleted' を語彙に足して、履歴を残したまま台帳から外せるようにします。
ALTER TABLE agents DROP CONSTRAINT IF EXISTS agents_status_check;
ALTER TABLE agents ADD CONSTRAINT agents_status_check
    CHECK (status = ANY (ARRAY['online', 'offline', 'isolated', 'error', 'inactive', 'deleted']));
