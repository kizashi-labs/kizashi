-- Migration 517: エージェント自身の更新が「中止」されたことを端末ごとに残す。
--
-- ## なぜ要るか
--
-- 2026-10-01 03:53Z、RHEL 検証端末（agent 11111111-…）の実行ファイルが手ビルド
-- （`-X main.Version=dev-e4d7052`、起動ログ上は既定値の 0.1.0）に差し替えられた。
-- 版が 0.1.0 なので update-check は毎時 1.4.21 を提示し、そのたびに端末は
--
--   更新を中止しました: … を 3 回試しましたが、再起動後も中身が変わっていません
--
-- で止まった（agent/internal/updater/updater.go）。**これが 4 日続き、サーバも
-- コンソールも誰も気づかなかった。** 見つかったのは SSM で端末を直接読んだから。
--
-- 中止は端末の ERROR ログにしか出ていなかった。ここはその報告先
-- （POST /api/v1/agents/:id/update-status）。
--
-- ## 何を置くか
--
-- agents に 6 列（migration 475・509 と同じく、1 端末 1 行の事実は新しい表に
-- しない。表を増やすと RLS 台帳・rlsTables・dbFreeRoutes が連鎖で動く）。
--
--   agent_update_abort_kind     中止の種類（attempts_exhausted / unverifiable /
--                               version_mismatch / no_variant / digest_mismatch /
--                               size_mismatch / downgrade）
--   agent_update_abort_error    端末が出した文言そのまま
--   agent_update_abort_target   提示された版
--   agent_update_abort_from     そのとき端末が名乗っていた版（0.1.0 が見えること）
--   agent_update_abort_at       最後に中止した時刻（毎時更新される）
--   agent_update_abort_since    同じ種類・同じ版の中止が始まった時刻
--
-- **since を別に持つのは「4 日続いた」を見せるため。** at だけだと、毎時
-- 書き換わるので常に「さっき失敗した」にしか見えない。
--
-- 端末が「最新です」と言われると記録を消させる（NULL に戻す）。
ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_update_abort_kind   TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_update_abort_error  TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_update_abort_target TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_update_abort_from   TEXT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_update_abort_at     TIMESTAMPTZ;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_update_abort_since  TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_agents_agent_update_abort_at
    ON agents (agent_update_abort_at DESC)
 WHERE agent_update_abort_kind IS NOT NULL;
