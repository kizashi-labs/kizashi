-- 562: 検知エンジン専用のロール edr_detect（認証まわりの表に届かない）。
--
-- ## なぜ要るか（2026-11-23 に検証 EC2 で実測）
--
-- 検知エンジン（detection）は、端末から届いたイベントの中身（攻撃者が作れる
-- データ）を Sigma / YARA / 相関で解析する。ところが
--
--   * コンテナの環境に **スーパーユーザ edr のパスワード（PGPASSWORD）** と edr の
--     DSN（DATABASE_URL）が渡っていた。実際の接続は edr_app だった（接続は 0 本）
--     ので **使わないのに持たされていた**
--   * その edr_app（migration 325）は全テーブルに DML を持つ。detection から
--     users（パスワードのハッシュ・MFA）、api_keys、登録トークン、settings が書けた
--     → 管理者を作る・API キーを足す・有効な登録トークンを作る、ができる
--
-- ## 何を許すか
--
-- 検知エンジンが触る表は多く（アラート・インシデント・通知・応答・UEBA・ルール…）、
-- 新しい検知器が足されるたびに増える。ingestion（migration 560）のような列ごとの
-- 許可は保守できないので、**既定は edr_app と同じ（全表に DML）にして、認証と
-- 資格情報の表からだけ外す**。cmd/detection が使う全パッケージを当たって、
-- 下の表を書く経路が無いことを確かめた（2026-11-23）:
--
--   読み書きとも不可   api_keys, agent_enrollment_tokens / _uses, agent_certificates,
--                      installer_tokens, mdm_enrollment_tokens, email_verification_tokens,
--                      password_reset_tokens, password_history, mfa_backup_codes,
--                      revoked_tokens, user_sessions, user_invitations, sso_configs,
--                      tenant_encryption_keys, license_info, uninstall_guards,
--                      mobile_push_tokens
--                      ＋ 資格情報の列を持つ表（ldap_configs.bind_password、
--                      oauth2_clients / service_accounts の client_secret_hash、
--                      脅威インテリジェンスの api_key など。列名で洗い出した）
--   読むだけ           settings（学習期間の起点）、audit_logs（内部不正の検知器）
--                      → 記録の書き換え・消去はできない
--                      notification_channels / siem_targets / siem_configs /
--                      webhook_targets / webhook_configs（送るために鍵を読む。
--                      書けると宛先を攻撃者のものへ向けられる）
--   users              id / email / full_name だけ読める（アラートに利用者名を載せる）
--   agents             読める。書けるのは隔離の 5 列（status / isolated_at /
--                      isolated_reason / isolated_by / updated_at）だけ
--                      （cmd/detection/adapter.go の IsolateAgent）。
--                      cert_renewal_token・rest_token_sha256・cert_pubkey_sha256 を
--                      書けると、CA 署名口から任意の端末の証明書を取れる（migration 560）
--
-- **新しい表は既定で edr_detect にも DML が付く**（下の DEFAULT PRIVILEGES）。
-- 認証や資格情報の表を足したら、ここと同じ形で外すこと。列名が
-- secret / password / token / api_key / private_key / credential / _hash / mfa / totp を
-- 含む表は、cmd/detection の DB テストが「edr_detect が書けない」ことを測る
-- （中身が秘密でないと確かめた表だけを、理由つきで除外している）。外し忘れはそこで落ちる。
--
-- ## パスワード
--
-- NOLOGIN で作る。api（所有者の接続を持つ）が起動のたびにパスワードを付け、
-- detection だけが読める共有ボリュームに置く（store.ProvisionRoleLogin）。

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_detect') THEN
        CREATE ROLE edr_detect NOLOGIN NOSUPERUSER NOBYPASSRLS
            NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO edr_detect;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO edr_detect;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO edr_detect;

DO $$
BEGIN
    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
        || 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO edr_detect',
        current_user);
    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public '
        || 'GRANT USAGE, SELECT ON SEQUENCES TO edr_detect',
        current_user);
END
$$;

-- 表が無い配備（古いスキーマ・OSS 版で落とした機能）でも止まらないよう、在るものだけ外す。
-- migration は 1 ファイル 1 トランザクションなので、ここで落ちると api が起動しない。
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'api_keys', 'agent_enrollment_tokens', 'agent_enrollment_token_uses',
        'agent_certificates', 'installer_tokens', 'mdm_enrollment_tokens',
        'email_verification_tokens', 'password_reset_tokens', 'password_history',
        'mfa_backup_codes', 'revoked_tokens', 'user_sessions', 'user_invitations',
        'sso_configs', 'tenant_encryption_keys', 'license_info', 'uninstall_guards',
        'mobile_push_tokens',
        -- 名前からは分かりにくいが、資格情報の列を持つ表（列名で洗い出した）
        'agent_enrollment_requests', 'ldap_configs', 'oauth2_clients', 'service_accounts',
        'recovery_codes', 'signup_registrations', 'mdm_integrations',
        'mobile_devices', 'phishing_recipients', 'live_response_sessions', 'pam_sessions',
        'log_sources', 'threat_feeds', 'threat_intel_feeds', 'tip_platforms'
    ] LOOP
        IF to_regclass('public.' || t) IS NOT NULL THEN
            EXECUTE format('REVOKE ALL ON public.%I FROM edr_detect', t);
        END IF;
    END LOOP;

    FOREACH t IN ARRAY ARRAY[
        'settings', 'audit_logs',
        -- 配信先の設定。送るために鍵や URL を読むが、書き換えられると通知や SIEM の
        -- 宛先を攻撃者のものに向けられる
        'notification_channels', 'siem_targets', 'siem_configs', 'webhook_targets', 'webhook_configs'
    ] LOOP
        IF to_regclass('public.' || t) IS NOT NULL THEN
            EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.%I FROM edr_detect', t);
        END IF;
    END LOOP;

    -- agents: 隔離の 5 列だけ書ける。行を作る・消すことはしない。
    IF to_regclass('public.agents') IS NOT NULL THEN
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.agents FROM edr_detect;
        GRANT UPDATE (status, isolated_at, isolated_reason, isolated_by, updated_at)
            ON public.agents TO edr_detect;
    END IF;

    IF to_regclass('public.users') IS NOT NULL THEN
        REVOKE ALL ON public.users FROM edr_detect;
        GRANT SELECT (id, email, full_name) ON public.users TO edr_detect;
    END IF;
END
$$;
