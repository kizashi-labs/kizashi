-- フォレンジックのジョブを端末へ送り出した時刻（forensics_jobs.started_at）。
--
-- 結果を待つ期限は、pending なら作った時刻から、running なら送り出した時刻から
-- 数える。作った時刻だけで数えると、端末が止まっている間に作ったジョブは、
-- 端末が戻ってすぐ送り出されても、取得の途中で期限切れになり結果が捨てられる。
ALTER TABLE forensics_jobs ADD COLUMN IF NOT EXISTS started_at TIMESTAMPTZ;
