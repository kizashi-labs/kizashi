-- フォレンジックのジョブが失敗した理由（forensics_jobs.error_msg）。
--
-- ジョブは端末へ届いていなかった（api が誰も購読しない件名に出していた）ので、
-- 失敗も成功も記録されたことがない。端末からの CommandAck で結果を受けるように
-- したので、失敗したときの理由（「プロセスが見つからない」など）を残す。
ALTER TABLE forensics_jobs ADD COLUMN IF NOT EXISTS error_msg TEXT;
