-- 610: 取り込みが処理した通の ID（B13 (1)、送り直しの重なりを落とす）。
--
-- agent は受領数（ServerCommand.batches_received）が届く前にストリームが切れた
-- 通を退避へ戻して送り直す。サーバが既に保存していた通なら二重に入る。
-- agent は通ごとの ID を EventBatch.sequence_id に載せ、ingestion は
-- 処理した通の ID をストリームの途中でも 5 秒ごとに書き足し（残すのは 1 時間）、
-- ストリームの終わりに末尾（最大 4096 件）を書き直す（残すのは 7 日）。
-- 送り直しの印が立った通だけを照合する（internal/ingestion/batch_dedup.go）。
--
-- メモリだけでは足りない: 重なりが一番起きるのは ingestion の再起動（ストリームが
-- 切れる原因そのもの）で、再起動するとメモリは消える。複数台のときは別の台へ
-- 繋ぎ直す。
--
-- テナントの持ち物ではない。入るのは端末の ID と乱数の ID と時刻だけで、
-- テレメトリの中身は無い。読み書きするのは ingestion（edr_ingest）だけ。
-- keep_until を過ぎた行は、同じ端末の分を書くときに ingestion が消す。
-- 途中の分を 7 日残すと、端末 1 台で 1 日約 17 万行ずつ積もる。
-- 既にある行は長い方に延ばす（ON CONFLICT DO UPDATE。だから UPDATE も要る）。
CREATE TABLE IF NOT EXISTS ingest_batch_ids (
    agent_id    UUID        NOT NULL,
    batch_id    BIGINT      NOT NULL,
    keep_until  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (agent_id, batch_id)
);

CREATE INDEX IF NOT EXISTS idx_ingest_batch_ids_agent_keep
    ON ingest_batch_ids (agent_id, keep_until);

GRANT SELECT, INSERT, UPDATE, DELETE ON ingest_batch_ids TO edr_ingest;
