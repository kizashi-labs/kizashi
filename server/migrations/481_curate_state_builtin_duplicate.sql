-- 481: curate_state に 'builtin_duplicate' を許可する。
--
-- 278 が CHECK を作った時点の語彙は pending / deferred / enabled / quarantined
-- の 4 つだった。その後 `CurateService.RunRound` に 5 つ目
-- (`builtin_duplicate` = Go 組み込み Sigma と題名が重なるので見送った)
-- が足されたが、**CHECK には追記されなかった**。
--
-- 結果、`stampCurateState(ctx, "builtin_duplicate", ...)` は毎回 23514 で
-- 拒否されていた。これは静かには終わらない:
--
--   * `tick.FailComponent` がこの回を「終えられなかった」に落とすので、
--     curate_scheduler の `edr_scheduler_last_success_timestamp_seconds` は
--     **プロセス起動から一度も進まない**。実測 (2026-09-14, 検証EC2):
--     runs=7 / failures=7 / last_success 無し ——
--     `EDRSchedulerNeverSucceeded` が鳴っていたのはこれ。
--   * 見送り理由が書けないので、重複で見送ったルールは状態ビューで
--     `deferred`（＝次の周回で有効化される）と同じ顔で並ぶ。
--     **重なりは待っても解消しない**ので、この 2 つは別の事実。
--     `CurateStatus.Duplicate` はどの配備でも恒久的に 0 だった。
--
-- CHECK 追記漏れはこの repo で 4 度目（events.event_type で 3 回）。
-- `curate_state_constraint_test.go` が、Go が書きうる値と
-- migration が許す値の差をこれ以降ラチェットする。

ALTER TABLE rules DROP CONSTRAINT IF EXISTS rules_curate_state_check;
ALTER TABLE rules ADD CONSTRAINT rules_curate_state_check
    CHECK (curate_state IS NULL OR curate_state = ANY (ARRAY[
        'pending'::text,
        'deferred'::text,
        'enabled'::text,
        'quarantined'::text,
        'builtin_duplicate'::text
    ]));
