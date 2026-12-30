-- 586: pg_stat_statements を作る（台帳 P4-39）
--
-- 「どのクエリが DB を食っているか」を事後に取るための拡張。
-- システム画面（system_handler.go の slow_queries）は既にこのビューを読みに
-- 行っているが、拡張が無いので毎回エラーを記録して空を返していた。
--
-- ★**読み込まれている環境でだけ作る。** shared_preload_libraries に入って
-- いない環境で作ると、拡張は作れてもビューを読むたびにエラーになる。
-- 拡張の部品が入っていない環境（管理型の Postgres など）では CREATE が落ちて
-- api の起動ごと止まる。どちらも避け、条件を満たさなければ何もしない。
-- 読み込みを足した後に api が再起動すれば、この migration は既に適用済み
-- なので作られない —— そのときは手で `CREATE EXTENSION pg_stat_statements;`
-- を打つ（docs は台帳 P4-39 の手順）。
DO $$
BEGIN
    IF current_setting('shared_preload_libraries', true) LIKE '%pg_stat_statements%'
       AND EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_stat_statements') THEN
        CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
    ELSE
        RAISE NOTICE 'pg_stat_statements は読み込まれていないので作りません（shared_preload_libraries=%）',
            current_setting('shared_preload_libraries', true);
    END IF;
END
$$;
