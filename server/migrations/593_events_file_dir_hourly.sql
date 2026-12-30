-- 典型ディレクトリ（buildTypicalDirs）を事前集計から数える（台帳 P4-40 の続き）。
--
-- ★**実測 (2026-12-10、検証 EC2)**: 591・592 でプロセスと通信先が 1 秒未満に
-- なった後も、ベースライン再構築は 4 分 6 秒 → 3 分 50 秒しか縮まなかった。残りは
-- この文で、反映後の pg_stat_statements（edr_app）は 24 回・平均 52.7 s・read 平均
-- 17.8 万ブロック。いちばん多い端末（ip-10-0-0-10）を単独で測ると冷えて 47.6 s、
-- 温まって 10.5 s（30 日ぶんの file イベントを読む時間がほぼすべて）。
--
-- 1 日分で「端末 × ディレクトリ × 1 時間」の組の数を数えると、生の行数の
-- 1/29〜1/34 だった（ip-10-0-0-10: 116,452 → 3,397、ENDPOINT-01: 35,226 → 1,223）。
--
-- ★**ディレクトリを切り出す式は問い合わせ側（typical_dirs.go の typicalDirsSQL）と
-- 同じにする。** ずれると 3 分割した答えが events だけで数えた答えと変わる。
-- 空のディレクトリ（パスにディレクトリ部分が無い）は CAGG にも残し、問い合わせ側で
-- 外す（外す場所を 1 か所にする）。
--
-- tenant_id・WITH NO DATA・start_offset を窓より長くする理由は 557 と同じ
-- （CAGG は events_raw から作るので RLS が効かない。migration の中で refresh すると
-- api の起動が止まる。窓より短いと過去が永久に実体化されない）。透かしが無い
-- あいだは今までどおり events だけで読むので、反映直後から答えは同じ。
CREATE MATERIALIZED VIEW events_file_dir_hourly
WITH (timescaledb.continuous) AS
SELECT time_bucket('1 hour', "time")  AS bucket,
       COALESCE(tenant_id, '00000000-0000-0000-0000-000000000001'::uuid) AS tenant_id,
       agent_id,
       regexp_replace(raw_data->>'path', '[^/\\]*$', '') AS dir,
       count(*)                       AS n
FROM events_raw
WHERE event_type = 'file'
  AND raw_data->>'path' IS NOT NULL
GROUP BY 1, 2, 3, 4
WITH NO DATA;

-- 実体化された最新のバケットが必ず完全になるよう end_offset は 1 バケット分
-- （問い合わせ側は max(bucket) + 1 時間を透かしとして使う）。
SELECT add_continuous_aggregate_policy('events_file_dir_hourly',
    start_offset      => INTERVAL '31 days',
    end_offset        => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

-- 窓は 30 日なので、それより古い集計は要らない（生の events は 90 日で落ちる）。
SELECT add_retention_policy('events_file_dir_hourly', INTERVAL '45 days');

-- 実行時の接続（最小権限）から読めるようにする（明示的に付与する理由は 557 と同じ）。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_app') THEN
        GRANT SELECT ON events_file_dir_hourly TO edr_app;
    END IF;
END $$;
