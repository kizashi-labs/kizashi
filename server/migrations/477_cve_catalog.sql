-- 477: CVE 台帳（NVD + CISA KEV の取り込み先）
--
-- `vulnerabilities` は「端末 × パッケージ」の行で、同じ CVE が何行にも散る。
-- CVE そのものの属性（説明文・CVSS ベクタ・公開日・野外悪用の有無）は端末に
-- 依らない公開情報なので、行ごとに複製せずこの表に 1 行だけ置く。
--
-- テナント列を持たない。公開情報なので RLS も不要 —— どのテナントが読んでも
-- 同じ内容で、自組織の資産情報は一切含まれない。
CREATE TABLE IF NOT EXISTS cve_catalog (
    cve_id               TEXT PRIMARY KEY,

    -- ── NVD 由来 ──────────────────────────────────────────────────────────
    description          TEXT        NOT NULL DEFAULT '',
    cvss_score           NUMERIC(4,1),
    cvss_vector          TEXT        NOT NULL DEFAULT '',
    -- NVD の baseSeverity を normalizeNVDSeverity で寄せた値。空 = 未取得。
    --
    -- **'low' は当面入らない**。normalizeNVDSeverity が low を medium へ畳む
    -- ためで、これは「低リスクだけの端末を対応不要に見せない」ための意図的な
    -- 設計（vulnerability_scanner.go にその理由がある）。CHECK に残してあるのは、
    -- その判断が変わったときに migration を足さずに済ませるため。
    severity             TEXT        NOT NULL DEFAULT ''
                             CHECK (severity IN ('', 'critical', 'high', 'medium', 'low')),
    -- CVSS v3 の AV / AC。空 = 未取得（v2 しか無い CVE では埋まらない）。
    attack_vector        TEXT        NOT NULL DEFAULT ''
                             CHECK (attack_vector IN ('', 'network', 'adjacent', 'local', 'physical')),
    attack_complexity    TEXT        NOT NULL DEFAULT ''
                             CHECK (attack_complexity IN ('', 'low', 'high')),
    published_at         TIMESTAMPTZ,
    last_modified_at     TIMESTAMPTZ,
    cwe_ids              TEXT[]      NOT NULL DEFAULT '{}',
    reference_urls       TEXT[]      NOT NULL DEFAULT '{}',

    -- ── CISA KEV 由来（野外で悪用が確認された CVE のカタログ）─────────────
    kev                  BOOLEAN     NOT NULL DEFAULT FALSE,
    kev_name             TEXT        NOT NULL DEFAULT '',
    kev_vendor_project   TEXT        NOT NULL DEFAULT '',
    kev_product          TEXT        NOT NULL DEFAULT '',
    kev_required_action  TEXT        NOT NULL DEFAULT '',
    kev_date_added       DATE,
    kev_due_date         DATE,
    kev_known_ransomware BOOLEAN     NOT NULL DEFAULT FALSE,

    -- ── 取り込みの足跡 ────────────────────────────────────────────────────
    -- どちらも NULL 可。**片方だけ埋まっている状態が正常にありうる**:
    -- KEV は全件を一括で取り込むので、まだ自社端末で検出していない CVE の
    -- 行が先に立つ。NVD 側はその CVE を実際に検出してから引く。
    nvd_synced_at        TIMESTAMPTZ,
    kev_synced_at        TIMESTAMPTZ,

    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 未取得ぶんの拾い出し（nvd_synced_at IS NULL を先頭から順に引く）で使う。
CREATE INDEX IF NOT EXISTS idx_cve_catalog_nvd_synced
    ON cve_catalog(nvd_synced_at NULLS FIRST);
CREATE INDEX IF NOT EXISTS idx_cve_catalog_kev
    ON cve_catalog(kev) WHERE kev = TRUE;
CREATE INDEX IF NOT EXISTS idx_cve_catalog_cvss
    ON cve_catalog(cvss_score DESC NULLS LAST);
