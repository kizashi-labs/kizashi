-- グループの色（agent_groups.color）。
--
-- グループ画面の作成フォームには色の選択があったが、受ける列が無く、選んだ色は
-- 捨てられていた。画面は一覧の並び順で色を割り振っていたので、グループを足したり
-- 消したりするたびに色が入れ替わった。`#rrggbb` だけを受ける（handler が確かめる）。
-- NULL は「選んでいない」で、画面は並び順の色を使う。
ALTER TABLE agent_groups ADD COLUMN IF NOT EXISTS color TEXT
  CHECK (color IS NULL OR color ~ '^#[0-9a-fA-F]{6}$');
