-- サービスアカウント（service_accounts）に tenant_id と RLS を与える
--
-- 109 で作られたまま tenant_id も方針も無く（この表を変える migration は他に無い）、
-- /admin/service-accounts の読み書きは一覧が条件なし、ほかは `WHERE id = $1` だけだった。
-- テナントの admin が、他テナントのアカウントを一覧・変更・削除・有効切替でき、
-- シークレットを再発行して新しい値を受け取れた。
--
-- ## 既存行の寄せ方
--
-- 作成者（created_by）のテナントへ。ハンドラは created_by を認証済みの利用者から
-- 入れており、要求の本文からは受け取らないので、持ち主の証拠になる（609 とは違う）。
--
-- 作成者が分からない行（created_by が無い・利用者が消えた）は **NULL のまま残す**。
-- 資格情報なので、既定テナントのものだと決めつけない。NULL の行はプラットフォーム
-- 運用者にだけ見え、運用者が確かめて消すか再発行する。
--
-- DEFAULT は付けない。テナントを書き忘れた INSERT を既定テナントへ黙って入れると、
-- 書き忘れに気づけない（付けなければ NULL になり、運用者以外では下の方針が断る）。
ALTER TABLE service_accounts ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(id);

-- users は FORCE RLS（455）。BYPASSRLS の無い所有者で流すと、名乗らない結合は 0 行に
-- なって黙って何もしない。このトランザクションの中だけ名乗る（ランナーは 1 本ごとに
-- トランザクションを張る。546 と同じ）。
SELECT set_config('app.tenant_id', 'system', true);
UPDATE service_accounts s
   SET tenant_id = u.tenant_id
  FROM users u
 WHERE s.tenant_id IS NULL
   AND s.created_by = u.id
   AND u.tenant_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_service_accounts_tenant ON service_accounts(tenant_id, created_at DESC);

-- WITH CHECK は書かない（USING がそのまま使われる。606 / 609 と同じ）。
-- 持ち主の分からない行は、運用者の既定のテナントの接続にだけ見せる。運用者のテナントを
-- PLATFORM_TENANT_ID で変えた配備では SQL からそれを読めないので、NULL の行は誰にも
-- 見えない（開ける側ではなく閉める側に倒す）。
ALTER TABLE service_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_accounts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS service_accounts_tenant_isolation ON service_accounts;
CREATE POLICY service_accounts_tenant_isolation ON service_accounts
    USING (tenant_id::text = current_setting('app.tenant_id', TRUE)
           OR current_setting('app.tenant_id', TRUE) = 'system'
           OR (tenant_id IS NULL
               AND current_setting('app.tenant_id', TRUE) = '00000000-0000-0000-0000-000000000001'));
