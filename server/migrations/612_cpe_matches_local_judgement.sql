-- 612: cpe_matches を「手元で版を判定した結果」に作り替える
--
-- NVD の virtualMatchString は、vendor が `*` だと版の範囲を見ずに CVE を返す
-- （2026-12-22 実測: file 5.45 に、4.12 より前だけが対象の CVE-2004-1304）。
-- 返ってきた ID をそのまま「この版に影響する」と保存していたので、版に関係なく
-- 製品の過去の CVE が並んでいた。今後は応答の configurations を手元で評価する
-- （internal/scheduler/cpe_judge.go）。
--
-- judged_by は、その行を作った判定の世代。既存の行は 0 で、いまの世代と違う行は
-- 「未照会」と同じ扱いになる（スキャナーは使わず、CPEMatcher が 14 日を待たずに
-- 引き直す）。ここで行を消さないのは、CVE があった製品から先に引き直すため。
ALTER TABLE cpe_matches
    ADD COLUMN IF NOT EXISTS judged_by INTEGER NOT NULL DEFAULT 0;

-- 特定の OS の上でだけ該当する CVE（{"CVE-…": ["windows"]}）。ここに無い CVE は
-- どの OS でも該当する。cve_ids はどれかの OS で該当するものすべてを持つ。
ALTER TABLE cpe_matches
    ADD COLUMN IF NOT EXISTS os_limited JSONB NOT NULL DEFAULT '{}'::jsonb;

-- 該当するとも、しないとも言えなかった CVE（製品名は一致したが、版の記載が無い・
-- 在庫からは分からない条件が付いている、など）。脆弱性の行もアラートも作らないが、
-- 「影響なし」とは区別して残す。
ALTER TABLE cpe_matches
    ADD COLUMN IF NOT EXISTS unverified_cve_ids TEXT[] NOT NULL DEFAULT '{}';

COMMENT ON COLUMN cpe_matches.judged_by IS
    '判定の世代（store.CPEJudgeVersion）。違う世代の行は使わず、引き直す';
COMMENT ON COLUMN cpe_matches.unverified_cve_ids IS
    '該当するか確かめられなかった CVE。影響なしではない';
