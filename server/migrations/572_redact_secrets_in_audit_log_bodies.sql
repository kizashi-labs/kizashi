-- 監査ログに既に入っている平文の秘密を伏せ字に置き換える。
--
-- **実測 (2026-12-02、検証 EC2)**: `audit_logs` 1,728 行のうち本文を持つ 306 行を
-- 調べたところ、**13 行に本物の秘密が平文で入っていた**（値は読まず、長さと
-- 伏せ字 `__set__` との一致だけで判定した）:
--
--     /api/v1/settings              4 行  enrollment_token 36 文字
--                                         = いま有効な登録トークンそのもの
--     /api/v1/users                 1 行  利用者のパスワード 19 文字（2026-10-08、201）
--     /api/v1/admin/notifications*  8 行  smtp_password 10/16/19 文字
--
-- （同じ経路の 4 行は `smtp_password` が 7 文字 = `__set__` で、漏れていない。
--   通知チャンネルは画面側で伏せ字を往復させる仕掛けがあり、そちらは効いていた。）
--
-- 書き込み側は同じ変更で直した（`internal/middleware/audit_body.go` が**項目名**で
-- 伏せる。以前は**経路名**の列挙で、`/settings`・`/users`・`/notifications` はどれも
-- 当たらなかった —— `/users` は本文に `password` があるのに経路名に無いので素通り
-- していた）。この migration は**既に書かれてしまった行**を片付ける。
--
-- ★**なぜ残しておけないか。** 監査ログは既定で消えない
-- （`data_retention_cleaner` の監査保持は 0 日 = 削除しない。実測で 90 日より
--   古い行が 985 行そのまま残っていた）。つまり平文は**無期限に残る**。
--
-- ★**署名との関係。** 監査ログの署名は出力時の HMAC で、行ごとのハッシュは
-- 持っていない（`audit_sign_handler.go`）。だから保存済みの署名は壊れない。
-- ただし**以前に出した署名つきエクスポートは、書き換え後の再エクスポートとは
-- 一致しなくなる**。消すのではなく伏せ字に置き換えるので、どの項目が送られたかは
-- 残る。
--
-- ★**過剰に伏せる向きに外れる。** `enrollment_token_legacy_until` は日時であって
-- 秘密ではないが、`token` を含むので伏せられる。値は `settings` 表から読めるので
-- 失うものは無く、例外の一覧を足すと「一覧が追随しない」側の罠に戻る。
--
-- ★**冪等である。** `__set__` 自身も `[^"]+` に当たって `__set__` に置き換わる。
-- 空の値（`""`）は `[^"]+` に当たらないので伏せない —— 空に伏せ字を置くのは
-- 「設定されている」という嘘になる（`RedactedSecret` の注記と同じ理由）。

DO $$
DECLARE
    changed integer;
BEGIN
    IF to_regclass('public.audit_logs') IS NULL THEN
        RAISE NOTICE '572: audit_logs がありません。何もしません';
        RETURN;
    END IF;

    -- ★**綴りの alternation は必ず非捕獲 `(?:…)` にする。** 捕獲にすると
    -- この式だけ群が 1 つ増え、置換文字列の後方参照の番号が段ごとに変わる。
    --
    -- **実測 (2026-12-02)**: 最初はここを捕獲群で書き、3 段すべてに
    -- `\1__set__\3` を渡していた。2 段目・3 段目には群が 2 つしか無いので
    -- `\3` は存在せず、**PostgreSQL は誤りを返さずに空へ落とす** ——
    -- 結果、閉じ引用符が消えて JSON が壊れ、`"webhook_url":"__set__,` と
    -- 次の項目へなだれ込んだ（伏せ切れていない 8 文字 `__set__,` として
    -- 検出した）。**実データに当てるまで気づかなかった。**
    -- ★★**値の部分を `[^"]+` にしない。** JSON の文字列はエスケープされた
    -- 引用符（`\"`）を含みうるので、`[^"]+` は**その手前で止まる**。
    --
    --     {"password":"prefix\"still-secret"}
    --       → {"password":"__set__"still-secret"}
    --          ★後半が残り、しかも JSON が壊れる
    --
    -- `(?:[^"\\]|\\.)+` なら、引用符は**バックスラッシュに続くときだけ**
    -- 値の一部として食べるので、本物の閉じ引用符を飛び越えない。
    -- 実データ 19 行には該当するものが無かった（測定では出なかった）が、
    -- この migration は他の配備でも走る。Codex の指摘で直した。
    WITH redacted AS (
        UPDATE audit_logs
           SET request_body = regexp_replace(
                                regexp_replace(
                                  regexp_replace(
                                    request_body,
                                    -- 名前に秘密らしい綴りを含む項目
                                    '("[^"]*(?:password|secret|token|api_key|apikey|credential|_key)[^"]*"[[:space:]]*:[[:space:]]*")(?:[^"\\]|\\.)+(")',
                                    '\1__set__\2', 'gi'),
                                  -- webhook の URL は経路の中に鍵が埋まっている
                                  '("[^"]*hook_url[^"]*"[[:space:]]*:[[:space:]]*")(?:[^"\\]|\\.)+(")',
                                  '\1__set__\2', 'gi'),
                                -- 素の "url" も webhook URL の別綴りとして受理される
                                '("url"[[:space:]]*:[[:space:]]*")(?:[^"\\]|\\.)+(")',
                                '\1__set__\2', 'gi')
         WHERE request_body IS NOT NULL
           AND request_body <> ''
           AND request_body <> '[redacted]'
           AND (
                 request_body ~* '"[^"]*(password|secret|token|api_key|apikey|credential|_key|hook_url)[^"]*"[[:space:]]*:[[:space:]]*"(?:[^"\\]|\\.)+"'
                 -- 素の "url" は上の「名前に含む」では拾えない（別に見る）
                 OR request_body ~* '"url"[[:space:]]*:[[:space:]]*"(?:[^"\\]|\\.)+"'
               )
        RETURNING 1
    )
    SELECT count(*) INTO changed FROM redacted;

    RAISE NOTICE '572: audit_logs の本文に入っていた秘密を伏せ字にしました（% 行）', changed;

    -- ★**安全弁。** 上の置換を通っても秘密らしい項目の値が伏せ字になっていない
    -- 行は、本文を丸ごと落とす。
    --
    -- 置換は「JSON の文字列」という形を仮定している。**仮定が崩れた行では、
    -- 部分的に伏せて残りを残す**のがいちばん悪い（漏れたまま、直したつもりになる）。
    -- 形が合わない行は数が少ないはずなので、項目名を失っても丸ごと落とすほうを採る。
    --
    -- 崩れ方は実際にある: 本文は 500 バイトで切られていたので（この同じ変更で
    -- 直した）、**値の途中で終わっている行**がある。実測で 8 行、うち 4 行は
    -- `/api/v1/settings` の `"server_grpc_ur...` だった。切れた項目が秘密なら、
    -- 閉じ引用符が無いので置換は当たらない。
    WITH dropped AS (
        UPDATE audit_logs
           SET request_body = '[redacted]'
         WHERE request_body IS NOT NULL
           AND request_body <> ''
           AND request_body <> '[redacted]'
           AND (
                 request_body ~* '"[^"]*(?:password|secret|token|api_key|apikey|credential|_key|hook_url)[^"]*"[[:space:]]*:[[:space:]]*"(?!__set__")[^"]'
                 OR request_body ~* '"url"[[:space:]]*:[[:space:]]*"(?!__set__")[^"]'
               )
        RETURNING 1
    )
    SELECT count(*) INTO changed FROM dropped;

    RAISE NOTICE '572: 形が合わず伏せ切れなかった本文を丸ごと落としました（% 行）', changed;
END
$$;
