-- 「どの 1 時間に、どの IP・ドメイン・ハッシュが出たか」の事前集計。
-- 遡及の IOC 照合（scheduler/retro_ioc_hunter.go）が先に引く。
--
-- ★**実測 (2026-12-24、検証 EC2)**: 遡及照合は新しい IOC を過去 30 日の events に
-- 当てる。1 件も当たらなくても 30 日ぶんを読み直すので、
--
--	pg_stat_statements（12-08 からの通算）  44 回  平均 261 s  最大 1,053 s
--	                                       read 60.4 万ブロック（約 4.7 GB）/回
--	IP の IOC 4,000 件・network・30 日を単独で  90 秒の時間切れまでに終わらない
--
-- 一方で値の種類は少ない（同日の直近 1 日）:
--
--	network  31,397 行  宛先 IP 203 種類
--	file    155,735 行  うち sha256 を持つのは 3,235 行（1,534 種類）
--	process 256,924 行  うち sha256 を持つのは 279 行（54 種類）
--
-- 先にこの集計で「IOC の値が出た 1 時間」を引き、そこだけ events を読む。
--
-- ★**これは絞り込みであって、答えではない。** 一致の判定は必ず events で
-- やり直す。だから値は先頭 255 文字だけ持てばよい（照合側も同じ長さに切って
-- 引く。余計に当たることはあっても、取りこぼさない）。切らないと、端末が長い
-- 値を 1 件送っただけで btree の行の上限（約 2.7 KB）に当たり、refresh が
-- 失敗し続ける。
--
-- ★**events_network_dest_hourly（592）は使えない。** ポートが 0・無しの通信を
-- 外している。遡及照合はそれらにも当てるので、使うと取りこぼす。
--
-- 小文字化は照合側（huntFieldInTenant の lower）と揃える: IP はそのまま、
-- ドメインとハッシュは小文字。
--
-- tenant_id・WITH NO DATA・start_offset を窓（30 日）より長くする理由は 557・591 と
-- 同じ。実体化されていない範囲は events から読むので、反映直後から答えは同じ。
CREATE MATERIALIZED VIEW events_ioc_values_hourly
WITH (timescaledb.continuous) AS
SELECT time_bucket('1 hour', "time")  AS bucket,
       COALESCE(tenant_id, '00000000-0000-0000-0000-000000000001'::uuid) AS tenant_id,
       event_type,
       left(CASE event_type
                WHEN 'network' THEN raw_data->>'dst_ip'
                WHEN 'dns'     THEN lower(raw_data->>'query')
            END, 255)                          AS value,
       left(lower(raw_data->>'sha256'), 255)   AS sha256,
       left(lower(raw_data->>'md5'), 255)      AS md5,
       left(lower(raw_data->>'sha1'), 255)     AS sha1,
       count(*)                                AS n
FROM events_raw
WHERE (event_type = 'network' AND raw_data->>'dst_ip' IS NOT NULL)
   OR (event_type = 'dns'     AND raw_data->>'query'  IS NOT NULL)
   OR (event_type IN ('process', 'file', 'image_load')
       AND COALESCE(raw_data->>'sha256', raw_data->>'md5', raw_data->>'sha1') IS NOT NULL)
GROUP BY 1, 2, 3, 4, 5, 6, 7
WITH NO DATA;

SELECT add_continuous_aggregate_policy('events_ioc_values_hourly',
    start_offset      => INTERVAL '31 days',
    end_offset        => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

-- 窓は 30 日なので、それより古い集計は要らない（生の events は 90 日で落ちる）。
SELECT add_retention_policy('events_ioc_values_hourly', INTERVAL '45 days');

-- 実行時の接続（最小権限）から読めるようにする（明示的に付与する理由は 557 と同じ）。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_app') THEN
        GRANT SELECT ON events_ioc_values_hourly TO edr_app;
    END IF;
END $$;
