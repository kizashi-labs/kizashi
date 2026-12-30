-- ログ分析（解析ルールと検索ジョブ）にテナントを持たせる
--
-- 113 で作ったまま、log_parse_rules / log_analysis_jobs にはテナント列が
-- 無かった。/admin/log-analysis はテナントの admin が呼べるので:
--
--   - 検索ジョブの件数を、**全テナントの audit_logs** で数えていた。語を変えて
--     ジョブを作れば、他社の監査ログに特定のメールアドレスや操作が
--     「あるか無いか」を確かめられた（2026-10-22、2 テナントの手元で再現:
--     他テナントの行にしか無い語で result_count=1）
--   - 他テナントのジョブ（検索語つき）が一覧に並び、結果も引けた
--   - 他テナントの解析ルールを読み・書き換え・削除できた
--     （ルールはどこからも読まれていないので、影響は画面の中だけ）
--
-- 既存のジョブは作った利用者のテナントを継ぐ。手掛かりの無いもの
-- （created_by が NULL ─ CreateJob はこれまで書いていなかった）とルールは
-- 既定テナントへ（496 と同じ扱い）。そのうえで NOT NULL にする —— 書き手が
-- tenant_id を入れ忘れたとき、23502 ではっきり落ちる方を選ぶ。

ALTER TABLE log_parse_rules   ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);
ALTER TABLE log_analysis_jobs ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

UPDATE log_analysis_jobs j
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE u.id = j.created_by
   AND j.tenant_id IS NULL
   AND u.tenant_id IS NOT NULL;

UPDATE log_analysis_jobs
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

UPDATE log_parse_rules
   SET tenant_id = '00000000-0000-0000-0000-000000000001'
 WHERE tenant_id IS NULL;

ALTER TABLE log_parse_rules   ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE log_analysis_jobs ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_log_parse_rules_tenant   ON log_parse_rules (tenant_id, priority, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_log_analysis_jobs_tenant ON log_analysis_jobs (tenant_id, created_at DESC);
