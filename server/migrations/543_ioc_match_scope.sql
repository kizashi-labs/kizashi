-- 543: IOC に「どの向きの通信で照合するか」を持たせる。
--
-- Blocklist.de・CINS Army は「攻撃してきた送信元」の一覧で、こちらから
-- つなぎに行く先の判定には使えない。クラウドの IP は使い回されるので、
-- 攻撃元として載った IP が、翌日には正規のサービスの裏にいる。
--
-- 実測 (2026-11-04, 検証EC2): 30 日の IOC アラート 114 件は、すべて Blocklist.de の
-- 4.247.188.233（Microsoft Azure の帯域）に、Windows 2 台の taskhostw.exe・
-- MoUsoCoreWorker.exe（Windows Update）が 443 番で外向きにつないだもの（sev7）。
--
--   any    … 送信元・宛先のどちらでも照合（既定。C2 の一覧・手入力など）
--   source … 送信元（相手から来た通信）だけで照合
--
-- 同じ値が別の一覧にも載ったら any に広げる（store.IOCStore.BulkInsert）。
ALTER TABLE ioc_entries
    ADD COLUMN IF NOT EXISTS match_scope TEXT NOT NULL DEFAULT 'any';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'ioc_entries_match_scope_check'
    ) THEN
        ALTER TABLE ioc_entries
            ADD CONSTRAINT ioc_entries_match_scope_check CHECK (match_scope IN ('any', 'source'));
    END IF;
END $$;

-- 既に取り込んだ分。取り込み時の説明文（threat_feeds_handler.go の
-- "Auto-imported from " + フィード名）で見分ける。
UPDATE ioc_entries
   SET match_scope = 'source'
 WHERE type = 'ip'
   AND match_scope = 'any'
   AND (description LIKE 'Auto-imported from Blocklist.de%'
        OR description LIKE 'Auto-imported from CINS Army%');
