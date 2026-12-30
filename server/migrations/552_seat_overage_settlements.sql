-- 552_seat_overage_settlements.sql
--
-- 契約台数の超過を**どの月について請求に載せたか**の記録。
--
-- 利用規約 §7.2 の翌月精算を実際に請求へ載せる（台帳 P3-3）。根拠の数字は
-- seat_usage_daily（migration 551）に日ごとに溜まっており、この表は
-- **「もう請求した」**だけを持つ。
--
-- ## 二重請求を止めるのがこの表の仕事である
--
-- ★**year_month を UNIQUE にしてある。** 精算は人が引くコマンド
-- （cmd/settle-overage）で、月末にまとめて流す。やり直しや取り違えで 2 回
-- 流れたときに**同じ月を 2 回請求する**のが最悪の結果なので、DB の一意制約で
-- 止める（アプリの条件分岐だけに頼らない）。
--
-- ★**Stripe の invoice item の id も残す。** 「請求したつもり」と「請求した」を
-- 区別できるようにするため。id が無い行は、Stripe への書き込みが成功した証拠が
-- 無いということである。
--
-- ## 式と単価を行ごとに残す
--
-- §7.2 は「超過分」の測り方を書いていない。2026-11-16 時点の判断は
-- **月のピーク × ¥500/EP（暫定）**だが、暫定なので変わり得る。あとから
-- 「この請求はどの式で出したのか」を追えるように、式の名前と単価を行に残す
-- （設定を見に行くと、変更後には当時の値が分からなくなる）。

CREATE TABLE IF NOT EXISTS seat_overage_settlements (
    id                      BIGSERIAL PRIMARY KEY,
    -- 'YYYY-MM'。同じ月を 2 回請求しないための一意制約。
    year_month              TEXT        NOT NULL UNIQUE,
    -- 請求した超過台数（この行の根拠。式の適用結果）。
    overage                 INTEGER     NOT NULL,
    -- 適用した式。いまは 'monthly_peak' のみ。
    formula                 TEXT        NOT NULL,
    -- 1 台あたりの単価（JPY。Stripe の最小単位＝円）。
    unit_amount_jpy         INTEGER     NOT NULL,
    -- 請求額（overage * unit_amount_jpy）。計算し直さずに読めるように持つ。
    amount_jpy              INTEGER     NOT NULL,
    stripe_customer_id      TEXT        NOT NULL,
    -- Stripe への書き込みが成功した証拠。dry-run では行を作らない。
    stripe_invoice_item_id  TEXT        NOT NULL,
    -- 誰が流したか（運用者の名乗り）。
    settled_by              TEXT        NOT NULL DEFAULT '',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_seat_overage_settlements_created
    ON seat_overage_settlements (created_at DESC);

COMMENT ON TABLE seat_overage_settlements IS
    '契約台数の超過を請求に載せた記録。year_month が UNIQUE なので同じ月は 2 回請求できない。利用規約 §7.2';
COMMENT ON COLUMN seat_overage_settlements.formula IS
    '適用した式（monthly_peak）。§7.2 は測り方を書いていないので、当時の判断を行に残す';
COMMENT ON COLUMN seat_overage_settlements.stripe_invoice_item_id IS
    'Stripe への書き込みが成功した証拠。この列が埋まっている行だけが「請求した」';
