-- 598: 検知エンジン（edr_detect）が AI 外部送信の同意の列だけを読めるようにする。
--
-- ## なぜ要るか
--
-- 検知エンジンの Claude エージェントは、送る直前に管理者の同意
-- （license_info.ai_external_optin。/admin/license の「AI 外部送信」）を確かめる
-- （PR #2475、server/internal/aiconsent）。ところが migration 562 は license_info を
-- edr_detect から丸ごと外している（license_key を持つ表なので）。そのままだと
-- 同意の読み出しが permission denied で落ち、**同意しても検知エンジンは永久に
-- 送らない**（読めない＝同意なしに倒す）。Codex のレビュー指摘（#2475 P1）。
--
-- ## 何を許すか
--
-- **読むだけ、id と ai_external_optin の 2 列だけ。** license_key・プラン・上限は
-- 読めないまま。書けないまま（同意を書き換えられると、管理者の判断を検知エンジンが
-- 上書きできる）。cmd/detection/detect_role_db_test.go が、同意を読めることと
-- license_key を読めないことの両方を edr_detect で測る。

DO $$
BEGIN
    IF to_regclass('public.license_info') IS NOT NULL
       AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_detect') THEN
        GRANT SELECT (id, ai_external_optin) ON public.license_info TO edr_detect;
    END IF;
END
$$;
