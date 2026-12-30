-- 典型的なプロセス（topProcesses）を事前集計から数える（台帳 P4-40 の続き）。
--
-- ★**実測 (2026-12-10、検証 EC2)**: P4-40（#2366）で再構築の 3 文を
-- events_hourly へ移したあと、残った重い文の筆頭がこれだった。
--
--	pg_stat_statements（12-08 からの通算）
--	  topProcesses（api の BaselineRebuilder）   52 回  平均 70.2 s  read 24.4 万ブロック/回
--	  topProcesses（detection の BuildBaseline）  48 回  平均 47.1 s  read 24.2 万ブロック/回
--
--	いちばん多い端末（ip-10-0-0-10、30 日で process 623 万行）を単独で
--	EXPLAIN (ANALYZE, BUFFERS): 389.9 s・read 79.8 万・hit 28.6 万
--	欲しいのは上位 50 件（その端末の process_name は 513 種類）
--
-- 30 日ぶんの process イベントを毎回全部読み、process_name ごとに数えて
-- 上位 50 件だけを返している。数える単位（端末 × process_name × 1 時間）で
-- 事前集計しておけば、窓の大半はこの CAGG の数百〜数千行で済む。
--
-- ★**ueba_process_hourly（557）は使えない。** 鍵が image_path で、
-- topProcesses が数えるのは process_name。同じプロセスでも別の値になる
-- （パスの有無・大文字小文字）ので、置き換えると典型プロセスの名前が変わる。
--
-- ★**tenant_id を持たせ、問い合わせ側で 469 のビューと同じ条件で絞る。**
-- topProcesses は events（RLS ビュー）を読んでいたので、名乗ったテナントの
-- 行しか数えていなかった。CAGG は events_raw に作るので RLS が効かない。
-- COALESCE も 469・557 と同じ形にする（NULL の行が落ちると答えが変わる）。
--
-- ★**start_offset は窓（30 日）より長く、WITH NO DATA にする。** 理由は 557 と同じ:
-- 窓より短いと過去が永久に実体化されず速くならない。migration の中で refresh
-- すると api の起動が数分止まる。問い合わせ側は透かしを見て窓を 3 つに割り、
-- 実体化されていない範囲は events から読むので、**初日から答えは同じ**で、
-- 埋まるにつれて速くなる（透かしが無いあいだは今までどおり events だけで読む）。
CREATE MATERIALIZED VIEW events_process_name_hourly
WITH (timescaledb.continuous) AS
SELECT time_bucket('1 hour', "time")  AS bucket,
       COALESCE(tenant_id, '00000000-0000-0000-0000-000000000001'::uuid) AS tenant_id,
       agent_id,
       raw_data->>'process_name'      AS process_name,
       count(*)                       AS n
FROM events_raw
WHERE event_type = 'process'
GROUP BY 1, 2, 3, 4
WITH NO DATA;

-- 実体化された最新のバケットが必ず完全になるよう end_offset は 1 バケット分
-- （問い合わせ側は max(bucket) + 1 時間を透かしとして使う）。
SELECT add_continuous_aggregate_policy('events_process_name_hourly',
    start_offset      => INTERVAL '31 days',
    end_offset        => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

-- 窓は 30 日なので、それより古い集計は要らない（生の events は 90 日で落ちる）。
SELECT add_retention_policy('events_process_name_hourly', INTERVAL '45 days');

-- 実行時の接続（最小権限）から読めるようにする。明示的に付与する理由は 557 と同じ
-- （使い捨て DB で自動付与されなかった）。読めないと透かしが読めず、その回の
-- 再構築は失敗として数えられる（planHourly と同じ扱い）。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_app') THEN
        GRANT SELECT ON events_process_name_hourly TO edr_app;
    END IF;
END $$;
