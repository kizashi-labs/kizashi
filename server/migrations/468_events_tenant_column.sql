-- 468: events にテナント列を持たせる（保護機構は 469）
--
-- 背景:
--   `internal/store/tenant_policy_ratchet_test.go` が「テナント列か agent_id を
--   持つのに RLS 方針が無い表」を名前で固定しており、その一覧の先頭にあるのが
--   **`events`（生テレメトリ）** だった。アラートは 453 で塞いだが、その材料は
--   素通しのまま残っていた。検証環境のテナントは 3 件なので、机上の話ではない。
--
-- ★★ events に RLS は張れない（実測、TimescaleDB 2.25.2 / pg16）:
--
--     ALTER TABLE events ENABLE ROW LEVEL SECURITY;
--     ERROR:  operation not supported on hypertables that have columnstore enabled
--
--   圧縮を外せば張れるが、今度は圧縮に戻せない:
--
--     ALTER TABLE events SET (timescaledb.compress, ...);
--     ERROR:  columnstore cannot be used on table with row security
--
--   **RLS と圧縮は二者択一。** events は検証環境で 47,842,118 行 / 13 GB
--   （圧縮後）で、15 チャンクのうち 9 が圧縮済み。圧縮を捨てる選択肢は
--   ディスクの都合で採れない（検証EC2 は過去にディスク枯渇で SSH ごと落ちた）。
--   よって保護機構は RLS ではなく **security_barrier ビュー**にする（469）。
--   どちらも「非所有者・非スーパーユーザで繋いでいること」が前提で、それは
--   `APP_DATABASE_URL`（edr_app / migration 325）が満たす。
--
-- この migration は列だけを足す。ビューを被せるのは 469 で、そこまでは
-- **挙動は一切変わらない**。
--
-- ── 意図的にやらないこと ────────────────────────────────────────────
--
-- (a) 外部キー（REFERENCES tenants(id)）を付けない。
--     FK の追加は既存行の検証走査を伴い、47,842,118 行・圧縮チャンク 9 本に
--     対して起動時トランザクションの中で走らせるのは割に合わない。テナントを
--     書くのは ingestion の 1 経路だけで、そこは agents 行から引く（agents 側に
--     FK がある）。
--
-- (b) 索引を張らない。
--     ビューの述語は `tenant_id = current_setting(...)` だが、いま端末は 7 台
--     すべて既定テナントに属しており選択性が無い。索引を張っても使われない
--     一方、47,842,118 行に対する索引構築は起動時 migration で走らせる作業では
--     ない。テナントが実際に分かれ、かつ計画が悪化したときに、そのときの
--     実測を添えて別 migration で張る。
--
-- (c) 既存行を埋め戻さない。
--     圧縮チャンクへの UPDATE は展開と再圧縮を伴う。既存行は NULL のままで、
--     469 のビューが **NULL を既定テナントとして扱う**（当時 agents は全台が
--     既定テナントだったので、これは推測ではなく事実の写し）。保持方針が
--     90 日なので NULL は自然に減る。

ALTER TABLE events
    ADD COLUMN IF NOT EXISTS tenant_id UUID;

-- 既定値は 452 / 466 と同じ式。
--
-- **ただし ingestion はこの既定に頼らない。** 取り込みは `app.tenant_id` に
-- `'system'` を名乗るので、既定に任せると全テナントのイベントが既定テナントに
-- 落ちる。ingestion は agent 行からテナントを引いて明示的に書く
-- （`internal/ingestion/handler.go` の `resolveTenant`）。この既定は
--   * 引けなかった端末（agents 行が無い）
--   * events に直接書く将来の経路
-- の落ち先で、**列が黙って NULL になるより既定テナントに寄る方が、読み出し
-- 側で「消える」より気づける**。
--
-- ADD COLUMN と SET DEFAULT を分けているのは 466 と同じ理由で、
-- `current_setting()` を含む既定は immutable ではないため、ADD COLUMN と
-- 同じ文で付けると PostgreSQL が全行書き換えの経路に落ちる。
ALTER TABLE events ALTER COLUMN tenant_id SET DEFAULT
    COALESCE(
        NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
        '00000000-0000-0000-0000-000000000001'::uuid);
