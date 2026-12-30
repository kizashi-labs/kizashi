-- 470: network_connections をテナントで絞る（events と同じ形。負債 P1-10 の残り）
--
-- `events` を 468/469 で塞いだときに「`network_connections` も同じ hypertable で
-- 同じ制約に当たる」と残していた分です。**機構は events と同じ**なので、
-- 理由の全文は 468 / 469 のヘッダを読んでください。要点だけ再掲します:
--
--   TimescaleDB は圧縮（columnstore）と RLS を同時に持てません。どちらを先に
--   有効にしても他方が拒まれます（2.25.2 / pg16 で実測）。だから RLS ではなく
--   **実体を退けて同名のビューで絞る**形にします。
--
-- この表は `agent_id` を持つのに方針が無く、`tenant_policy_ratchet_test.go` の
-- 一覧に載っていました。
--
-- ── events と違うところ（ここが本題） ──────────────────────────────
--
-- **この表は空です。** 検証環境の実測 (2026-09-06): **0 行 / 40 kB / チャンク 0**。
-- 書き手がコードに存在せず、`export_handler.go` にも「唯一の書き手はテストの
-- フィクスチャ」と既に書かれています（読み手は network_map / behavioral /
-- network_anomaly_detector の 3 箇所で、いずれも 0 行を読んでいます）。
--
-- 空であることが、events より**強い**形にできる理由です:
--
--   1. **ビューに `COALESCE` が要りません。** events は 4,800 万行の既存行が
--      NULL のままなので「NULL は既定テナント」という橋渡しが要りましたが、
--      ここは埋め戻す対象が無いので、素直な述語だけで済みます。
--   2. **埋め戻しを migration に入れられます。** 下の UPDATE は検証環境では
--      0 行のはずですが、行を持つ開発 DB でも正しく動くように入れてあります。
--      **0 行を期待する UPDATE を書いておくのは、期待が外れた環境で黙って
--      壊れないためです**（行があるのに NULL のままだと、その行はテナントを
--      名乗る接続から見えなくなります）。
--
-- ★ **いまが一番安い瞬間です。** 空のうちに列を足せば、埋め戻しも圧縮チャンクの
--   展開も要りません。events では 4,800 万行を抱えたあとに足すことになり、
--   ビュー側で NULL を吸収する仕掛けが必要になりました。
--
-- ── 意図的にやらないこと ────────────────────────────────────────────
--
-- (a) 外部キーを付けない。events と揃えます。この表は高頻度のフロー記録を
--     入れる設計（チャンク 1 日、圧縮 7 日、保持 30 日）なので、書き手が
--     実装されたときに行ごとの FK 検査を負わせたくありません。
-- (b) 索引を張らない。0 行に索引を張る意味がなく、`compress_segmentby` は
--     `agent_id` のままです。テナントが実際に分かれ、かつ計画が悪化したときに、
--     そのときの実測を添えて別 migration で張ってください。

ALTER TABLE network_connections
    ADD COLUMN IF NOT EXISTS tenant_id UUID;

-- 既定値は 452 / 466 / 468 と同じ式。
-- ADD COLUMN と分けているのも 468 と同じ理由（`current_setting()` を含む既定は
-- immutable ではないので、同じ文で付けると全行書き換えの経路に落ちます）。
ALTER TABLE network_connections ALTER COLUMN tenant_id SET DEFAULT
    COALESCE(
        NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid,
        '00000000-0000-0000-0000-000000000001'::uuid);

-- 埋め戻し。**検証環境では 0 行です。** 行を持つ環境（開発 DB など）で、
-- テナントを名乗る接続から既存行が見えなくなるのを防ぎます。
UPDATE network_connections n
   SET tenant_id = a.tenant_id
  FROM agents a
 WHERE a.id = n.agent_id
   AND n.tenant_id IS NULL;

-- 端末が引けなかった行（agents に無い agent_id）は既定テナントへ。
-- **NULL を残さないことが、ビューに COALESCE を書かない前提です。**
UPDATE network_connections
   SET tenant_id = '00000000-0000-0000-0000-000000000001'::uuid
 WHERE tenant_id IS NULL;

-- ── 実体を退けて、同名のビューを被せる ──────────────────────────────
DO $$
BEGIN
    -- 冪等: すでにビューになっているなら何もしない。
    IF EXISTS (
        SELECT 1 FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = 'network_connections'
          AND c.relkind = 'v'
    ) THEN
        RETURN;
    END IF;

    ALTER TABLE network_connections RENAME TO network_connections_raw;

    -- **`COALESCE` はありません。** 上で NULL を潰してあり、以後は既定値が
    -- 埋めるので、NULL を吸収する橋渡しが要りません（469 との違い）。
    --
    -- `security_barrier` も付けません。理由は 469 のヘッダに実測付きで
    -- あります（バリアの下には leakproof な演算子しか降りられないので、
    -- 索引が使われなくなる）。**行が越境して返ることはバリアの有無に
    -- 関わらず起きません。**
    EXECUTE $v$
        CREATE VIEW network_connections WITH (check_option = 'local') AS
        SELECT * FROM network_connections_raw
         WHERE tenant_id::text = current_setting('app.tenant_id', TRUE)
            OR current_setting('app.tenant_id', TRUE) = 'system'
    $v$;
END
$$;

-- ── 権限 ──────────────────────────────────────────────────────────
DO $$
DECLARE
    r record;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'edr_app') THEN
        RETURN;
    END IF;

    GRANT SELECT, INSERT, UPDATE, DELETE ON network_connections TO edr_app;

    -- 実体からは落とす。いまチャンクは 0 個だが、**0 個であることを仮定せず**
    -- 回す（469 と同じ形。将来書き手が実装されればチャンクは増えます）。
    REVOKE ALL ON network_connections_raw FROM edr_app;
    FOR r IN
        SELECT format('%I.%I', chunk_schema, chunk_name) AS rel
        FROM timescaledb_information.chunks
        WHERE hypertable_name = 'network_connections_raw'
    LOOP
        EXECUTE format('REVOKE ALL ON %s FROM edr_app', r.rel);
    END LOOP;
END
$$;

-- ── これ以降の migration へ ────────────────────────────────────────
--
-- **スキーマを触るなら `network_connections_raw` を対象にしてください。**
-- `network_connections` はビューなので `ALTER TABLE ... ADD COLUMN` 等は
-- 落ちます（静かに素通りはしないので気づけますが、綴りを間違える前に
-- 気づけるならその方が安い）。読み書きは `network_connections` のままで
-- 構いません —— そちらはビューを通ってほしいので、むしろそう書いてください。
--
-- 運用: **ビューはスーパーユーザも素通りさせません。** `psql` で所有者ロール
-- から見ても `app.tenant_id` が空なら 0 行です。`SET app.tenant_id = 'system';`。
