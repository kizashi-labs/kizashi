-- saved_searches に、管理画面が出す項目を足します。
--
-- ★**最初 471 を使い、main が同じ番号を取っていて衝突しました。**
-- 別ファイルなので git は競合として出しません。**マージが通っても
-- 番号は衝突します** —— 取り込んだあとに `ls migrations | sed s/_.*// |
-- sort -n | uniq -d` で確かめること。
--
-- 表は migration 251 で作られ、`/api/v1/search/saved`（利用者ごとの保存検索）
-- が読み書きしています。**管理画面 `/admin/saved-searches` は、同じ表に
-- 対してより広い模型を持っています** —— 説明文、共有フラグ、実行回数、
-- 最終実行日時。どれも 251 の時点では持っていません。
--
-- **`category` は足しません。** 画面の `Category` は
-- 'alerts' | 'events' | 'endpoints' | 'network' で、これは既存の `page` 列
-- （既定 'alerts'）とまったく同じ値域です。**同じ事実を 2 列に分けると、
-- どちらが正かを毎回決める羽目になります。** API 側で `page` を
-- `category` として出します。
--
-- `created_by` も足しません。`user_id` から `users` を引きます。

ALTER TABLE saved_searches
  ADD COLUMN IF NOT EXISTS description TEXT        NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS shared      BOOLEAN     NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS run_count   INTEGER     NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_run    TIMESTAMPTZ;

-- 共有されたものを引くための索引。管理画面の一覧は
-- 「自分のもの」＋「誰かが共有したもの」を出します。
CREATE INDEX IF NOT EXISTS idx_saved_searches_shared
  ON saved_searches(shared) WHERE shared = TRUE;
