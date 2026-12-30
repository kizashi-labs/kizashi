-- 560: 取り込みサービス専用の最小権限ロール edr_ingest。
--
-- ## なぜ要るか（2026-11-22 に検証 EC2 で実測）
--
-- 取り込みサービス（ingestion）は 9091 でインターネットに面している。ところが
--
--   * コンテナの環境に **スーパーユーザ edr のパスワード（PGPASSWORD）** と
--     edr の DSN（DATABASE_URL）が渡っていた。乗っ取られれば RLS も権限も無意味
--   * 実際の接続に使う edr_app（migration 325）は、ほぼ全テーブルに DML を持つ。
--     ingestion から次が書けた:
--       - settings（旧来の登録トークン）、agent_enrollment_tokens / _uses
--         → 有効な登録トークンを作れる
--       - agents.cert_renewal_token / cert_renewal_expires
--         → CA 署名口に `renew:<自分で置いたトークン>` を投げれば、**既存のどの端末の
--           証明書でも**作れる（更新の経路は鍵の照合を通らない）
--
-- #1356 で CA の秘密鍵は ingestion から外したが、署名口は DB を信用して署名する。
-- DB への書き込みが広ければ、鍵を持たなくても証明書は作れる。
--
-- ## 何を許すか
--
-- ingestion が実際に読み書きするものだけ（コードを 1 文ずつ当たって決めた。
-- 新しい書き込みを足したら、ここにも足すこと —— cmd/ingestion の統合テストが
-- edr_ingest で接続して実際の経路を通すので、足し忘れは 42501 で落ちる）。
--
--   agents          SELECT は表ごと（理由は下）。INSERT / UPDATE は書く列だけで、cert_renewal_* は含めない。
--                   DELETE（ReleaseAgentCertClaim が、自分で作った行を戻す）
--   settings / agent_enrollment_tokens / agent_enrollment_token_uses / uninstall_guards
--                   SELECT だけ（登録トークンの照合。消費は api 側の署名口が行う）
--   events（ビュー） INSERT
--   device_events   INSERT
--   alerts / response_actions / forensics_jobs / remediation_journal
--                   SELECT / UPDATE（オフライン警報の自動解決、コマンドの応答）
--
-- ## これでも残るもの
--
-- agents.cert_pubkey_sha256 / cert_issued_at は ingestion が正当に書く（ClaimAgentCert
-- など）ので、列の権限では塞げない。有効な登録トークンと組めば既存の端末 ID を
-- 乗っ取れる。塞ぐにはこの書き込みを署名口の側へ移す必要がある（別の作業）。
--
-- ## パスワード
--
-- NOLOGIN・パスワード無しで作る（git に秘密を載せない）。api が起動時に乱数の
-- パスワードを付けて LOGIN を許し、共有ボリューム（ca_signer、ingestion は読み取り
-- のみ）に置く（internal/store/ingest_role.go）。運用者の手作業は要らない。
--
-- 冪等: ロールは pg_roles を見て作る。GRANT は繰り返しても安全。

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_ingest') THEN
        CREATE ROLE edr_ingest NOLOGIN NOSUPERUSER NOBYPASSRLS
            NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO edr_ingest;

-- agents: SELECT は表ごと。
--
-- 最初は cert_renewal_token を除く列単位にしたが、2 つの理由でやめた:
--   * UpdateLastSeen は `RETURNING (xmax = 0)` で挿入か更新かを見分ける。xmax は
--     システム列で、列単位の SELECT では読めない（42501。統合テストで実測）
--   * **更新トークンは、更新のたびに NATS の commands.<id>.cert_renew で ingestion を
--     通って端末へ届く**（ingestion が中継役）。DB の列を隠しても、ingestion が見る
--     ものは変わらない。トークンを ingestion から隠すには、ハッシュで持つか、更新を
--     提示中の証明書に結び付けるかが要る（別の作業）
-- 効くのは書けないことの方 —— 下の INSERT / UPDATE は列単位で、cert_renewal_* を
-- 含めない。ingestion は自分で更新トークンを置けない。
GRANT SELECT ON agents TO edr_ingest;

-- INSERT: UpsertAgent / UpdateLastSeen / ClaimAgentCert が入れる列だけ。
-- **cert_renewal_* は入れられない**（DELETE してから入れ直す形でも置けない）。
GRANT INSERT (
    id, hostname, os_type, os_version, agent_version, ip_addresses, status,
    last_seen, tls_thumbprint, updated_at, enrolled_at,
    cert_issued_at, cert_pubkey_sha256
) ON agents TO edr_ingest;

-- UPDATE: ingestion が SET する列だけ（ON CONFLICT DO UPDATE の SET も含む）。
GRANT UPDATE (
    hostname, os_type, os_version, agent_version, ip_addresses, status,
    last_seen, tls_thumbprint, updated_at,
    cert_issued_at, cert_pubkey_sha256, cert_pubkey_sha256_prev, cert_not_after,
    protection_mode, telemetry_mode, telemetry_degraded_since, telemetry_detail,
    cpu_usage, memory_usage_mb, total_memory_mb, metrics_updated_at,
    rest_token_sha256, rest_token_issued_at, rest_token_used_at
) ON agents TO edr_ingest;

GRANT DELETE ON agents TO edr_ingest;

-- 登録トークンの照合は読むだけ。消費（use_count・利用記録）は api 側の署名口。
GRANT SELECT ON settings, agent_enrollment_tokens, agent_enrollment_token_uses,
    uninstall_guards TO edr_ingest;

GRANT INSERT ON events, device_events TO edr_ingest;

GRANT SELECT, UPDATE ON alerts, response_actions, forensics_jobs, remediation_journal
    TO edr_ingest;

-- INSERT する表の採番（serial / identity）に要るシーケンスだけ。
-- 列名を決め打ちしない（events_raw には id 列が無く、pg_get_serial_sequence は
-- 無い列でエラーになる —— 最初の版はそれで migration ごと落ちた）。表が所有する
-- シーケンスをカタログから引く。
DO $$
DECLARE
    seq regclass;
BEGIN
    FOR seq IN
        SELECT s.oid::regclass
          FROM pg_class s
          JOIN pg_depend d ON d.objid = s.oid AND d.deptype IN ('a', 'i')
          JOIN pg_class t ON t.oid = d.refobjid
          JOIN pg_namespace n ON n.oid = t.relnamespace
         WHERE s.relkind = 'S' AND n.nspname = 'public'
           AND t.relname IN ('device_events', 'events_raw')
    LOOP
        EXECUTE format('GRANT USAGE ON SEQUENCE %s TO edr_ingest', seq);
    END LOOP;
END
$$;
