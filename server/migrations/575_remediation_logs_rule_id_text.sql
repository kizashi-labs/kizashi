-- 575: remediation_logs.rule_id を UUID から TEXT にする（組み込みの規則の実行が 1 行も残らなかった）。
--
-- `176_remediation.sql` は rule_id を `UUID REFERENCES remediation_rules(id)` で作った。
-- しかし実行するのは組み込みの 4 本（`internal/remediation/builtins.go`）が大半で、
-- その ID は `rem-001-critical-isolate` のような**文字列**であり、remediation_rules にも
-- 行が無い。`persistLog` の INSERT は毎回
--
--   ERROR: invalid input syntax for type uuid: "rem-001-critical-isolate" (SQLSTATE 22P02)
--
-- で落ち、Warn を 1 行出すだけで捨てられていた。画面の実行履歴は api のメモリにしか無く、
-- 作り直すたびに消えた。`internal/metrics` の RemediationTriggers の注記が
-- 「remediation_logs は 4 か月空なのに、経路のどこにも欠陥が見つからない」と書いていたのは
-- これである（2026-12-03、検証 EC2 で rem-001 を無害な深刻度 9 で動かして実測。
-- response_actions には exempt が 2 行立ったのに、remediation_logs への書き込みは 2 回とも
-- この SQLSTATE で落ちた。台帳 P5-48）。
--
-- 外部キーも外す。組み込みの規則は remediation_rules に行を持たないので、型を合わせても
-- 外部キーで同じように落ちる。画面から足した規則（UUID）の ID もそのまま文字列で入る。
--
-- ★表名にスキーマ（public.）を付けないこと。store の契約検査は migration の SQL を
-- 読んで表を集めており、表名の前の `public` を表名と読んで「DB より
-- 1 件遅れている」と止まる（#2216 で 1 度落ちた）。
--
-- 既存の行は 1 行も無い見込みだが（上のとおり書けたことが無い）、あっても USING で残す。

DO $$
DECLARE
    c RECORD;
BEGIN
    IF to_regclass('remediation_logs') IS NULL THEN
        RETURN;
    END IF;
    -- 制約名に頼らず、rule_id に掛かった外部キーをすべて外す。
    FOR c IN
        SELECT con.conname
        FROM pg_constraint con
        JOIN pg_attribute att
          ON att.attrelid = con.conrelid AND att.attnum = ANY (con.conkey)
        WHERE con.conrelid = 'remediation_logs'::regclass
          AND con.contype = 'f'
          AND att.attname = 'rule_id'
    LOOP
        EXECUTE format('ALTER TABLE remediation_logs DROP CONSTRAINT %I', c.conname);
    END LOOP;

    IF (SELECT data_type FROM information_schema.columns
         WHERE table_schema = 'public' AND table_name = 'remediation_logs'
           AND column_name = 'rule_id') = 'uuid' THEN
        ALTER TABLE remediation_logs
            ALTER COLUMN rule_id TYPE TEXT USING rule_id::text;
    END IF;
END $$;
