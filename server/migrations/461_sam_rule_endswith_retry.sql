-- migration 460 は「適用済み」と記録されたのに、1 行も更新していなかった
--
-- ## 何が起きたか
--
-- 460 の WHERE はこう書かれていた:
--
--     AND content LIKE '%config\SYSTEM%'
--
-- **PostgreSQL の LIKE ではバックスラッシュがエスケープ文字**なので、`\S` は
-- 「リテラルの S」と解釈され、パターンから `\` が消える。つまり実際には
-- `%configSYSTEM%` を探していて、`config\SYSTEM` には一致しない。
--
-- 結果、UPDATE は 0 行。`schema_migrations` には
-- `460_sam_rule_endswith.sql` が記録されているので、**適用したように見えて
-- 何もしていない。** 検証EC2 で実測して初めて分かった:
--
--     migration 460   適用済み（schema_migrations にある）
--     rules の中身    contains のまま（未修正）
--
-- 460 のファイルを直しても、記録済みなので再実行されない。だから新しい番号で
-- やり直す。
--
-- ## 直し方
--
-- `position()` を使う。**あれはパターンではなく部分文字列を探すので、
-- エスケープの解釈が入らない。** そもそも `config\SYSTEM` の条件は
-- 「対象を間違えないため」の保険で、name と type で既に一意に決まる。
-- 保険のつもりで足した条件が、更新そのものを止めていた。

UPDATE rules
   SET content    = replace(content, 'TargetFilename|contains:', 'TargetFilename|endswith:'),
       updated_at = NOW()
 WHERE name = 'SAM Database Access'
   AND type = 'sigma'
   AND position('TargetFilename|contains:' in content) > 0;

-- 効いたことを確かめる。**0 行だったら、それは失敗として落とす。**
-- 460 の教訓 —— 「適用済み」と「効いた」は別の事実で、記録されるのは前者だけ。
--
-- 新規環境では migration 014 が最初から endswith で入るので、ここは 0 行が
-- 正しい。既に endswith になっているならそれで良い、が「contains のまま残って
-- いる」のは駄目。その区別をして落とす。
DO $$
DECLARE
    still_contains int;
BEGIN
    SELECT count(*) INTO still_contains
      FROM rules
     WHERE name = 'SAM Database Access'
       AND type = 'sigma'
       AND position('TargetFilename|contains:' in content) > 0;

    IF still_contains > 0 THEN
        RAISE EXCEPTION
            'SAM Database Access が contains のまま % 件残っています。'
            'PowerShell の起動ごとに severity 9 のアラートが出て、自動隔離の閾値に達します',
            still_contains;
    END IF;
END $$;
