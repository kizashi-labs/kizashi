-- 611: 端末へのコマンドの送り箱（見直し B11）。
--
-- それまで端末へのコマンドは ingestion のメモリのキュー
-- （InMemoryCommandDispatcher）にしか無かった。しかも api → ingestion の中継
-- （JetStream の COMMANDS、durable=ingestion-bridge）は**メモリに積んだ時点で Ack**
-- していたので、次のどれでもコマンドが黙って消えた:
--
--   * ingestion の再起動（JetStream は Ack 済みなので送り直さない）
--   * stream.Send の失敗（Dequeue でキューを空にしてから送るので、失敗した 1 件と
--     その後ろの全部が消える）
--
-- いまは中継がここへ書いてから Ack し、送る側は stream.Send が成功した行にだけ
-- sent_at を付ける。送れなかった行は次の接続（別の台・再起動後を含む）で送る。
--
-- ★Send が成功した行は送り直さない。端末はコマンドの ID で重複を落とさないので
-- （agent/internal/response の Executor）、送り直すと kill_process が再利用された
-- PID を撃ち得る。Send の成功と端末の受信の間で消えた分は、response_actions の
-- 期限切れ（timeout）が拾う。隔離・解除はハートビートの突き合わせ
-- （x-edr-should-isolate）がもう 1 本の経路になっている。
--
-- テナントの持ち物ではない。読み書きするのは ingestion（edr_ingest）だけで、
-- ingestion は全テナントの端末を受けるのでテナントを名乗らない
-- （ingest_batch_ids と同じ扱い。tenant_policy_ratchet_test.go）。
--
-- agent_id を TEXT にするのは、件名（commands.<agent>.<type>）から来る値を型で
-- 落とさないため。uuid にすると、壊れた件名 1 通が 22P02 で毎回失敗する。
-- payload を BYTEA にするのは、api が publish した生の JSON を 1 バイトも変えずに
-- 端末へ運ぶため（jsonb はキーの順序と空白を変える）。
CREATE TABLE IF NOT EXISTS agent_command_queue (
    agent_id     TEXT        NOT NULL,
    id           TEXT        NOT NULL,
    type         TEXT        NOT NULL,
    payload      BYTEA       NOT NULL,
    issued_at    TIMESTAMPTZ NOT NULL,
    -- 並べ順。同じ端末への isolate と unisolate の順序を崩さない。
    queued_at    TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    -- これを過ぎても送れていなければ、送らずに捨てて数える（expired_unsent）。
    expires_at   TIMESTAMPTZ NOT NULL,
    -- 送る側が借りている間の期限。借りたまま落ちた台の分は、これが過ぎれば
    -- 別のストリームが送る。
    lease_until  TIMESTAMPTZ,
    -- 借りた者の印（借りるたびに作り直す）。送る直前にこれで借りを延ばし、
    -- 期限が切れて別の者が借り直した行を送らない（Codex の指摘）。
    lease_token  TEXT,
    -- 借りた回数。2 回目以降に送れたら resent と数える。
    attempts     INTEGER     NOT NULL DEFAULT 0,
    sent_at      TIMESTAMPTZ,
    acked_at     TIMESTAMPTZ,
    PRIMARY KEY (agent_id, id)
);

-- 送る側の照会（端末ごとの未送の行）だけに効く部分索引。送った行は数えない。
CREATE INDEX IF NOT EXISTS idx_agent_command_queue_unsent
    ON agent_command_queue (agent_id, queued_at)
    WHERE sent_at IS NULL;

GRANT SELECT, INSERT, UPDATE, DELETE ON agent_command_queue TO edr_ingest;
