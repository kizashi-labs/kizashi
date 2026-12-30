-- 621: 検知エンジン（edr_detect）を、端末へのコマンドの送り箱から外す。
--
-- 611 の agent_command_queue は ingestion（edr_ingest）だけが読み書きする表だが、
-- 新しい表には 562 の DEFAULT PRIVILEGES で edr_detect にも DML が付く。外し忘れて
-- いたので、検知エンジンの接続から**任意の端末宛てのコマンドを積めた**（ingestion は
-- 積まれた行をそのまま端末へ送る）。検知エンジンは攻撃者が作れるデータを解析するので、
-- 乗っ取られたときに届いてはいけない。検知エンジンのコードはこの表に触らない。
--
-- cmd/detection/detect_role_db_test.go が外し忘れを測っていたが、2026-12 は CI の
-- 予算切れで走っておらず、公開版の CI で見つかった（2026-12-30）。
DO $$
BEGIN
    IF to_regclass('public.agent_command_queue') IS NOT NULL
       AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_detect') THEN
        REVOKE ALL ON public.agent_command_queue FROM edr_detect;
    END IF;
END
$$;
