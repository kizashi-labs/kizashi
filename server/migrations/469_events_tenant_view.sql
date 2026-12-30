-- 469: events をテナントで絞る（実体を events_raw に退け、同名のビューを被せる）
--
-- 468 の続き。**なぜ RLS ではないのか**は 468 のヘッダに実測付きで書いた
-- （TimescaleDB の圧縮と RLS は二者択一で、events は 13 GB / 47,842,118 行）。
--
-- ── 形 ────────────────────────────────────────────────────────────
--
--   events      → events_raw に改名（hypertable・圧縮・連続集計・保持方針は
--                 すべて OID で紐づいているので改名で壊れない。実測済み）
--   events      = events_raw の上のビュー。テナントで絞る。
--
--   edr_app（`APP_DATABASE_URL` が指す非スーパーユーザ・非所有者ロール、
--   migration 325）から events_raw の権限を落とし、ビューにだけ権限を配る。
--   ビューは所有者（edr）の権限で実体を読むので、**アプリはビューを通る道
--   しか持たない**。
--
--   所有者ロールで繋いでいる限りこれは境界にならない（所有者は自分に
--   GRANT し直せる）。RLS の FORCE と違って所有者を縛れないのがビューの
--   限界で、だから前提は「APP_DATABASE_URL が edr_app を指していること」。
--   検証環境の api / ingestion / detection / detection-2 / updater は
--   2026-09-04 時点で 5 つとも edr_app で繋いでいることを確認済み。
--
-- ── security_barrier を付けない理由（実測） ────────────────────────
--
-- 最初は `WITH (security_barrier)` で作った。**脅威ハンティングが全走査に
-- なる。** バリアの下には leakproof な演算子しか降りられないので、
-- `raw_data @> '{...}'` （jsonb、leakproof ではない）が GIN 索引の
-- Index Cond になれず、ビューの外側の Filter に押し上げられる:
--
--   barrier あり:  Subquery Scan on events → Filter: (raw_data @> ...)
--                  ├ Seq Scan on _hyper_1_2_chunk        ← 索引が使われない
--   barrier なし:  Bitmap Index Scan on _hyper_1_2_chunk_idx_events_raw_gin
--                  Index Cond: (raw_data @> ...)          ← 使われる
--
-- ★★**この測定は 2026-09 のもので、いまは当たらない（2026-11-18 追記）。**
-- `query_engine.go` は `e.raw_data->>'<鍵>'` の形に変わり、`@>` を出さなく
-- なった。**`@>` は実行される SQL に 1 つも無い**（grep してこの注記だけ）。
-- GIN 索引（`raw_data jsonb_path_ops`）は 1,449 MB を占めて走査 0 回だったので
-- **migration 554 で落とした。** したがって上の「barrier なし」の利点は、
-- いま GIN には効かない —— barrier を付けない理由は、`->>` や `?` の述語が
-- ビューの内側に降りられること（降りないと `events` の全走査になる）の方である。
--
-- 47,842,118 行に対する全走査は運用に耐えない。バリアが守るのは
-- 「問い合わせの述語に**任意の関数**を混ぜられる相手」で、この配備には
-- いない —— `internal/hunting/query_engine.go` はフィールドを allowlist
-- (`allowedFields`)、演算子を eq/neq/contains/gt/lt の 5 種に固定し、値は
-- すべてプレースホルダで渡す。**行そのものが越境して返ることは
-- バリアの有無に関わらず起きない**（述語は必ず AND される）。バリアが
-- 増やすのは副次経路（エラーメッセージ・実行時間）への耐性だけで、
-- それと全走査を交換しない。
--
-- ★ 将来 `q.Filters` に任意の式やユーザー定義関数を通す機能を足すなら、
--   このビューを security_barrier に戻すこと。そのときは jsonb 検索の
--   計画を先に測る。
--
-- ── NULL の扱い ────────────────────────────────────────────────────
--
-- 468 は既存行を埋め戻していない（圧縮チャンクの UPDATE は展開と再圧縮を
-- 伴う）。ビューは **NULL を既定テナントとして扱う**。2026-09-04 時点で
-- agents は 7 台すべて既定テナント `...0001` に属しており、events の
-- 書き手は agents 行のある端末だけ（親を持たない agent_id は 0 件と実測）。
-- **推測ではなく、そのときの事実の写し。** 保持方針が 90 日なので NULL は
-- 自然に減り、消え切ったら COALESCE を外せる。
--
-- ★ 外す前に `SELECT count(*) FROM events_raw WHERE tenant_id IS NULL` を
--   見ること。2026-09-04 時点では 1970-01-01 のチャンクに 3,151 行で、
--   保持方針がなぜかこれを落としていなかった（別件）。
--
--   ★★**2026-11-18 に測り直すと 12,174,499 行（全体の 17%）。** 減っていない。
--   取り込みが `tenant_id` を入れずに書く経路が残っているということで、
--   **「保持方針で自然に消える」という見込みは外れている。** 直近 168 時間の
--   窓には NULL が 0 件なので、**古い行にだけ溜まっている**（埋め戻しが
--   されていない 468 以前の分）。COALESCE はまだ外せない。
--
-- ── これ以降の migration へ ────────────────────────────────────────
--
-- **スキーマを触る migration は `events_raw` を対象にすること。**
-- 新しいイベント型を足すときの `ALTER TABLE events ... events_event_type_check`
-- は、いま `events` がビューなので落ちます（ビューに CHECK は付けられない）。
-- **静かに素通りはせず、その migration が失敗する**ので気づけますが、
-- 綴りを間違える前に気づけるならその方が安い。
-- 読み書き（INSERT / SELECT）は `events` のままで構いません —— そちらは
-- ビューを通ってほしいので、むしろ `events` を使ってください。
--
-- ── 運用（psql から見るとき） ───────────────────────────────────────
--
-- **ビューはスーパーユーザも素通りさせません。** `DATABASE_URL`（所有者
-- ロール `edr`）で繋いでも、`app.tenant_id` が空なら `SELECT * FROM events`
-- は 0 行です。全件を見るときは `SET app.tenant_id = 'system';`。

DO $$
BEGIN
    -- 冪等: すでにビューになっているなら何もしない。
    IF EXISTS (
        SELECT 1 FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = 'events' AND c.relkind = 'v'
    ) THEN
        RETURN;
    END IF;

    ALTER TABLE events RENAME TO events_raw;

    EXECUTE $v$
        CREATE VIEW events WITH (check_option = 'local') AS
        SELECT * FROM events_raw
         WHERE COALESCE(tenant_id, '00000000-0000-0000-0000-000000000001'::uuid)::text
                 = current_setting('app.tenant_id', TRUE)
            OR current_setting('app.tenant_id', TRUE) = 'system'
    $v$;

    -- check_option = 'local' は INSERT / UPDATE にも同じ条件を課す。
    -- 名乗らない接続（app.tenant_id が空）は **読めず書けない**。
    -- 全テナントを跨ぐ背景の仕事は `store.WithSystemAccess` で 'system' を
    -- 名乗る（`internal/store/system_access.go`）。取り込みは gRPC の
    -- インターセプタが全ハンドラに張っている。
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

    -- ビューにだけ配る。
    GRANT SELECT, INSERT, UPDATE, DELETE ON events TO edr_app;

    -- 実体からは落とす。TimescaleDB は hypertable の ACL を chunk へ
    -- 伝播させるので REVOKE も届く（実測）が、**届いたことを仮定しない**。
    -- 既存 chunk には明示的に REVOKE を打つ。
    REVOKE ALL ON events_raw FROM edr_app;
    FOR r IN
        SELECT format('%I.%I', chunk_schema, chunk_name) AS rel
        FROM timescaledb_information.chunks
        WHERE hypertable_name = 'events_raw'
    LOOP
        EXECUTE format('REVOKE ALL ON %s FROM edr_app', r.rel);
    END LOOP;
END
$$;
