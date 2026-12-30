-- 483: CPE 辞書に製品として載っているか
--
-- `cpe_matches.cve_ids` が空配列のとき、意味が **2 つある**:
--
--	(a) 辞書に製品があり、そのバージョンに影響する CVE が無い  → 本当に脆弱性なし
--	(b) 辞書にその製品が無く、そもそも judgement できていない  → **未判定**
--
-- 479 の時点では両方が同じ `{}` で、画面上も区別が付かなかった。実測では
-- 照会済み 766 件のうち **714 件が空配列**で、その大半は (b) —— Ubuntu の
-- `apport-symptoms` や `bash-completion` のようなディストリ固有パッケージは
-- NVD の CPE 辞書に製品として登録されていない。
--
-- **(b) を「脆弱性なし」として並べると、見えていない脆弱性を「無い」と言う
-- ことになる。** この列はその 2 つを分ける。
ALTER TABLE cpe_matches
    ADD COLUMN IF NOT EXISTS product_known BOOLEAN;

COMMENT ON COLUMN cpe_matches.product_known IS
    'CPE 辞書に product が存在するか。NULL=未確認 / TRUE=辞書にある / FALSE=辞書に無い（判定できていない）';

-- 未確認ぶんの拾い出しに使う。
CREATE INDEX IF NOT EXISTS idx_cpe_matches_product_known
    ON cpe_matches(product_known) WHERE product_known IS NULL;

-- CVE が見つかった行は、辞書にあることが自明（照会で当たったのだから）。
-- **辞書を引き直さずにここで埋める** —— 714 件の確認で済むところを
-- 766 件に増やす理由が無い。
UPDATE cpe_matches
   SET product_known = TRUE
 WHERE product_known IS NULL
   AND COALESCE(array_length(cve_ids, 1), 0) > 0;
