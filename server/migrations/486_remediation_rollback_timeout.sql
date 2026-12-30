-- 自動対応ルールの「隔離の自動解除までの猶予」を保存する列。
--
-- remediation_rules 表 (migration 176) は RemediationRule 構造体とほぼ 1 対 1
-- だが、RollbackTimeout だけ列が無かった。
--
--   RollbackTimeout, when >0 and the rule contains isolate_network, schedules
--   automatic un-isolation after this duration unless an analyst approves first.
--
-- **これを保存しないと、再起動後に復元したルールは「解除されない隔離」になる。**
-- 0 は「自動解除しない」という意味を持つので、未設定と区別せず 0 を既定にする
-- （元の構造体も time.Duration のゼロ値が同じ意味）。
--
-- trigger_config / actions の JSONB に逃がすことは考えたが、前者は発火条件、
-- 後者は実行内容で、猶予はどちらでもない。意味の合わない場所に入れると、
-- 次に読む人が探せない。
ALTER TABLE remediation_rules
  ADD COLUMN IF NOT EXISTS rollback_timeout_seconds INTEGER NOT NULL DEFAULT 0;
