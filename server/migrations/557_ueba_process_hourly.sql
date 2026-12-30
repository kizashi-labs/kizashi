-- UEBA のプロセス走査を事前集計する（30 日窓の残り全部）。
--
-- ★**実測 (2026-11-19〜20、検証 EC2)**: #2021 でネットワーク件数を
-- events_hourly から読むようにしたら、30 日窓の内訳はこうなった:
--
--	total 44.242s  hours=720
--	  プロセス（1 回の走査で 2 つ分）  42.228s   ← **残り全部がこれ**
--	  エンティティ異常                 1.118s   （2m31.29s から）
--	  閾値の母集団                      790ms
--
-- 冷えているとき（ビルドでページが追い出された直後）は **4m44s** だった。
--
-- 走査しているのは 30 日ぶんの process イベント **8,128,058 行**で、欲しいのは
-- 端末ごとの distinct image 数と、1 台だけで見られた希少プロセス 15 件。
--
-- ★**粒度は「時間次」。CAGG の行数ではなく、尻尾の大きさで決まる。**
--
--	            CAGG の行数(30日)   未実体化の尻尾        尻尾の生の行数
--	日次         18,246             end_offset 1 日 → 約 2 日   約 542,000 行
--	時間次      139,463             end_offset 1 時間 → 約 2 時間  約 22,600 行
--
-- 最初は「日次（行数が 7.6 分の 1）」と結論したが、**それは尻尾を数えていな
-- かった**。`materialized_only=true` が既定なので未実体化の分は実値から読む
-- ことになり、**尻尾のほうが支配的**である。既存の events_hourly と粒度も揃う。
--
-- ★**start_offset は窓より長くする（31 日）。** 更新ポリシーは
-- `[now - start_offset, now - end_offset]` しか作り直さないので、**窓より短いと
-- 過去が永久に実体化されず、尻尾が 30 日ぶんを走査し続ける**（＝速くならない）。
-- `WITH NO DATA` にしても埋める仕事は消えず、起動時から定期実行へ移るだけ。
--
-- ★**`WITH NO DATA` にする理由は、起動を止めないため。** migration は
-- `cmd/api` の起動ごとに走るので、ここで 812 万行を refresh すると **起動が
-- 数分止まる**。問い合わせ側（ueba_handler.go）は透かしを見て窓を 3 つに割り、
-- 実体化されていない範囲は実値から読むので、**初日から答えは正しく、埋まるに
-- つれて速くなる**。
--
-- ★**min("time") を持たせるのは、first_seen が画面に出るから。** 時間次の
-- バケットにしても、表示する時刻は元の精度のまま。

-- ★**tenant_id を持たせる。** events は RLS ビューで、プロセス走査はこれまで
-- **ビュー自身がテナントを絞っていた**。CAGG は `events_raw`（ビューの下の
-- hypertable）に作るので RLS は効かない —— `tenant_id` を持たせずに置き換えると、
-- **希少プロセスの一覧と「1 台だけで見られた」の判定に他テナントのプロセスが
-- 混ざる。** エンティティ異常（#2021）は外側が `agents` をテナントで絞って
-- いたので問題にならなかったが、こちらは絞る相手が居ない。
--
-- ★**COALESCE は 469 のビューと同じ形にする。** 469 は
-- `COALESCE(tenant_id, '00000000-0000-0000-0000-000000000001'::uuid)` で
-- 絞っている（取り込みが tenant_id を入れずに書く経路が残っているため）。
-- ここで COALESCE を外すと、**NULL の行が CAGG から落ちて実値と答えが変わる。**
CREATE MATERIALIZED VIEW ueba_process_hourly
WITH (timescaledb.continuous) AS
SELECT time_bucket('1 hour', "time")  AS bucket,
       COALESCE(tenant_id, '00000000-0000-0000-0000-000000000001'::uuid) AS tenant_id,
       agent_id,
       raw_data->>'image_path'        AS image,
       count(*)                       AS n,
       min("time")                    AS first_seen
FROM events_raw
WHERE event_type = 'process'
GROUP BY 1, 2, 3, 4
WITH NO DATA;

-- 窓の最大（720 時間 = 30 日）より長く。end_offset は 1 バケット分にして、
-- **実体化された最新のバケットが必ず完全**になるようにする（問い合わせ側は
-- max(bucket) + 1 時間を透かしとして使う）。
SELECT add_continuous_aggregate_policy('ueba_process_hourly',
    start_offset      => INTERVAL '31 days',
    end_offset        => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour'
);

-- 生の events は 90 日で落ちる（002 の retention）。集計は 1 年残す。
SELECT add_retention_policy('ueba_process_hourly', INTERVAL '365 days');

-- 実行時の接続（最小権限）から読めるようにする。
--
-- ★**明示的に付与する。** 469 の ALTER DEFAULT PRIVILEGES で自動付与される
-- 見込みだが、使い捨て DB で作ったときは `has_table_privilege` が **false**
-- だった（2026-11-20 実測）。読めないと問い合わせ側は実値へ退避するので
-- 答えは変わらないが、**速くならないまま誰も気づかない。**
-- 役割が無い環境（開発用 DB など）でも落ちないように守る。
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_app') THEN
        GRANT SELECT ON ueba_process_hourly TO edr_app;
    END IF;
END $$;
