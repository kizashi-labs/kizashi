-- ハニーポットのアクセス記録に「模擬」の印を足す。
--
-- 画面の「模擬アクセス」（POST /admin/honeypots/:id/simulate）は管理者が
-- 送信元を選んで記録を作る。これまで本物のアクセスと同じ形で残ったので、
-- あとから見た人はその送信元から実際にアクセスがあったとしか読めなかった。
-- 既存の行は区別できないので false（本物扱い）のまま残す。
ALTER TABLE honeypot_accesses ADD COLUMN IF NOT EXISTS simulated BOOLEAN NOT NULL DEFAULT false;
