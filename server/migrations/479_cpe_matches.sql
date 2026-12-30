-- 479: CPE によるバージョン照合の結果
--
-- ソフト名で NVD を検索して最高スコアの CVE を採る旧来のやり方は、バージョンを
-- 見ていないので `telnet` に 1999 年の CVE (CVSS 10.0) を当てていた。ここは
-- 「この製品のこのバージョンに実際に影響する CVE」を保持する。
--
-- **照会結果のキャッシュでもある。** 在庫は検証環境で 775 種あり、NVD の
-- レート制限（API キー無しで 5 req/30s）では 1 周回に 40 件しか引けない。
-- 一度引いた (product, version) はここに残し、再照会しない。
CREATE TABLE IF NOT EXISTS cpe_matches (
    -- 照会に使った正規化済みの値。表示名やディストリのリビジョンではなく、
    -- NormalizeProduct / NormalizeVersion を通したあとの形。
    product      TEXT NOT NULL,
    version      TEXT NOT NULL,

    -- そのバージョンに影響する CVE。**空配列は「影響なし」という結果**で、
    -- 未照会とは違う（未照会ならこの行自体が無い）。
    cve_ids      TEXT[] NOT NULL DEFAULT '{}',

    -- 照合をどこまで信じてよいか。
    --   exact           — 提供元が配るバージョンそのままで照合できた
    --   upstream_distro — ディストリのパッケージ。上流版では該当するが、
    --                     **バックポートで修正済みの可能性がある**
    -- CPE は上流バージョンしか表せないので、後者を CPE だけでは確定できない。
    -- 正しく解くには USN/OVAL が要る。ここでは確定と偽らずに段階を残す。
    confidence   TEXT NOT NULL DEFAULT 'exact'
                     CHECK (confidence IN ('exact', 'upstream_distro')),

    queried_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (product, version)
);

-- 未照会ぶんの拾い出しと、古くなった行の引き直しに使う。
CREATE INDEX IF NOT EXISTS idx_cpe_matches_queried ON cpe_matches(queried_at);

-- ── vulnerabilities に照合の由来を持たせる ──────────────────────────────────
--
-- 既存行はすべてキーワード検索由来。**その中には、そのバージョンには影響しない
-- CVE が混ざっている**（実測: libxml2 2.9.13 に CVE-2008-3529 が当たっていたが、
-- 実際に影響する 23 件の中にその CVE は無い）。
--
-- 既定を 'keyword' にするのは、**既存行を「CPE で確認済み」に見せないため**。
-- 移行で黙って confidence を上げると、確認していないものが確認済みとして並ぶ。
ALTER TABLE vulnerabilities
    ADD COLUMN IF NOT EXISTS match_source TEXT NOT NULL DEFAULT 'keyword';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'vulnerabilities_match_source_check'
    ) THEN
        ALTER TABLE vulnerabilities
            ADD CONSTRAINT vulnerabilities_match_source_check
            CHECK (match_source IN ('keyword', 'cpe_exact', 'cpe_upstream_distro'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_vulnerabilities_match_source
    ON vulnerabilities(match_source);
