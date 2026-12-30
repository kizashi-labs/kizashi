-- 482: 特権セッションに「あとで見る」印を付けられるようにします。
--
-- 画面 (`/admin/privileged-sessions`) には旗のボタンがあり、
-- `POST /api/v1/admin/privileged-sessions/:id/flag` を呼んでいました。
-- **その綴りにルートはありません。** 実物は `/api/v1/pam/sessions` で、
-- 表もハンドラも登録も既にありますが、**印を残す列だけがありません**
-- でした。
--
-- 列を足さずに受け口だけ作ると、「押せるのに何も残らない」が増えます
-- （この repo で何度も出てきた形です）。一覧にも出すので、押した結果は
-- 次に開いたときに見えます。
ALTER TABLE pam_sessions ADD COLUMN IF NOT EXISTS flagged_at     TIMESTAMPTZ;
ALTER TABLE pam_sessions ADD COLUMN IF NOT EXISTS flagged_by     UUID;
ALTER TABLE pam_sessions ADD COLUMN IF NOT EXISTS flagged_reason TEXT;

-- 旗の立っているものを先に見たいので、部分索引にします。
CREATE INDEX IF NOT EXISTS idx_pam_sessions_flagged
  ON pam_sessions(flagged_at DESC) WHERE flagged_at IS NOT NULL;
