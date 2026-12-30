-- イベント画面のタイムライン・ヒートマップを事前集計から読む。
--
-- ★**実測 (2026-11-25、検証 EC2、edr_app・テナント設定込み)**:
-- `/api/v1/events/timeline` の 24 時間窓は、同じ問い合わせが
--
--	1 回目  22.0s   ← キャッシュが冷えている
--	2 回目   0.86s
--	3 回目   0.74s
--
-- と振れ、画面からは 12〜33 秒かかっていた（7 日窓は 1 回目 13.2s）。
-- 24 時間で約 65 万行を数えるのに本体を数百 MB 読む。最新の chunk は 3.2GB、
-- shared_buffers は約 1GB で、取り込みに数分で追い出されるので、**画面を開く
-- たびに「1 回目」になる。** 計画もロールも関係しない（どちらも温まれば 1 秒以下）。
--
-- ★**events_hourly（002）を使わない理由は tenant_id が無いこと。** events は
-- RLS ビュー（469）で行の tenant_id で絞っている。events_hourly を agents で
-- 絞ると、**削除された端末のイベントが実値の枝には出て CAGG の枝からは消え**、
-- 枝によって答えが変わる。557（ueba_process_hourly）と同じく、ビューと同じ
-- COALESCE で tenant_id を持たせる。
--
-- ★**start_offset は窓の最大（7 日）より長くする（8 日）。** 更新ポリシーは
-- `[now - start_offset, now - end_offset]` しか作り直さないので、短いと過去が
-- 実体化されず、尻尾が窓のほとんどを実値で読み続ける（557 の注記）。
--
-- ★**`WITH NO DATA`。** migration は cmd/api の起動ごとに走るので、ここで
-- 埋めると起動が止まる。問い合わせ側（events_handler.go）は透かしと古い端を
-- 見て窓を 3 つに割り、実体化されていない範囲は実値から読むので、**初日から
-- 答えは正しく、埋まるにつれて速くなる。**
CREATE MATERIALIZED VIEW IF NOT EXISTS events_timeline_hourly
WITH (timescaledb.continuous) AS
SELECT time_bucket('1 hour', "time") AS bucket,
       COALESCE(tenant_id, '00000000-0000-0000-0000-000000000001'::uuid) AS tenant_id,
       agent_id,
       event_type,
       count(*) AS n
FROM events_raw
GROUP BY 1, 2, 3, 4
WITH NO DATA;

-- end_offset は 1 バケット分にして、実体化された最新のバケットが必ず完全に
-- なるようにする（問い合わせ側は max(bucket) + 1 時間を透かしとして使う）。
SELECT add_continuous_aggregate_policy('events_timeline_hourly',
    start_offset      => INTERVAL '8 days',
    end_offset        => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour',
    if_not_exists     => true
);

-- 窓は最長 7 日。生の events（90 日）より長く持つ理由が無い。
SELECT add_retention_policy('events_timeline_hourly', INTERVAL '30 days', if_not_exists => true);

-- 実行時の接続（最小権限）から読めるようにする。557 と同じく明示的に付与する
-- （読めないと問い合わせ側は実値へ退避するので、答えは変わらず速くならない）。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_app') THEN
        GRANT SELECT ON events_timeline_hourly TO edr_app;
    END IF;
END $$;
