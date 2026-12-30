-- 典型的な通信先（buildTypicalDests）を事前集計から数える（台帳 P4-40 の続き）。
--
-- ★**実測 (2026-12-10、検証 EC2)**: いちばん多い端末（ip-10-0-0-10、30 日で
-- network 93 万行）を edr_app・system で単独に EXPLAIN (ANALYZE, BUFFERS):
-- 123.6 s・read 45.9 万・hit 2.2 万。返すのは上位 30 件（41,420 組から）。
--
-- 1 日分で「端末 × 宛先 × ポート × プロトコル × 1 時間」の組の数を数えると、
-- 生の行数に対して 1/8〜1/34 だった（3 台。宛先の無い接続を外したあと）:
--
--	端末               生の行   時間ごとの組
--	ip-10-0-0-10      30,584        898
--	ip-10-0-0-11       9,070        282
--	WIN-ENDPOINT-01     5,025        601
--
-- ★**宛先が分からない接続を外す条件は CAGG の側にも書く。** 問い合わせ側
-- （typical_dests.go の typicalDestsSQL）と同じ式にしておかないと、3 分割した
-- 答えが events だけで数えた答えとずれる。プロトコルの正規化（空なら TCP、
-- 大文字）も同じ式で持つ。
--
-- tenant_id・WITH NO DATA・start_offset を窓より長くする理由は 557 と同じ
-- （CAGG は events_raw から作るので RLS が効かない。migration の中で refresh すると
-- api の起動が止まる。窓より短いと過去が永久に実体化されない）。透かしが無い
-- あいだは今までどおり events だけで読むので、反映直後から答えは同じ。
CREATE MATERIALIZED VIEW events_network_dest_hourly
WITH (timescaledb.continuous) AS
SELECT time_bucket('1 hour', "time")  AS bucket,
       COALESCE(tenant_id, '00000000-0000-0000-0000-000000000001'::uuid) AS tenant_id,
       agent_id,
       raw_data->>'dst_ip'            AS host,
       raw_data->>'dst_port'          AS port,
       upper(COALESCE(NULLIF(raw_data->>'protocol',''), 'TCP')) AS proto,
       count(*)                       AS n
FROM events_raw
WHERE event_type = 'network'
  AND COALESCE(raw_data->>'dst_ip','') NOT IN ('', '::', '0.0.0.0')
  AND COALESCE(NULLIF(raw_data->>'dst_port',''),'0') <> '0'
GROUP BY 1, 2, 3, 4, 5, 6
WITH NO DATA;

-- 実体化された最新のバケットが必ず完全になるよう end_offset は 1 バケット分
-- （問い合わせ側は max(bucket) + 1 時間を透かしとして使う）。
SELECT add_continuous_aggregate_policy('events_network_dest_hourly',
    start_offset      => INTERVAL '31 days',
    end_offset        => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

-- 窓は 30 日なので、それより古い集計は要らない（生の events は 90 日で落ちる）。
SELECT add_retention_policy('events_network_dest_hourly', INTERVAL '45 days');

-- 実行時の接続（最小権限）から読めるようにする（明示的に付与する理由は 557 と同じ）。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_app') THEN
        GRANT SELECT ON events_network_dest_hourly TO edr_app;
    END IF;
END $$;
