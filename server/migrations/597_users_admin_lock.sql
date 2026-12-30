-- 管理者によるアカウントのロック（P3-1）。
--
-- ユーザー管理の画面には「ロック」のボタンがあり PUT /admin/users/:id/lock を
-- 呼んでいたが、サーバに経路も、ロックを覚える列も無かった。
--
-- ★既存の locked_until には相乗りしない。あれはパスワードの誤入力による
-- 自動ロックで、ログインのときにしか見ない（期限付き・成功すると消える）。
-- 管理者のロックは**認証のたびに**見て、ログイン中のセッションも断る。
-- locked_until を認証のたびに見るようにすると、誰でも誤入力を 5 回送るだけで
-- ログイン中の本人を追い出せてしまう。だから列を分ける。
ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_locked_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_locked_by TEXT;
