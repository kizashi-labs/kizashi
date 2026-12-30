-- 551_seat_usage_daily.sql
--
-- 契約台数の超過を**翌月精算できるように記録する**ための表。
--
-- 利用規約 §7.2 は「利用エンドポイント数が契約数を超過した場合、超過分については
-- 翌月に精算いたします」と定めているが、実装は上限に達すると新規登録を
-- 402 agent_limit_reached で**拒否**していた（台帳 P3-3）。つまり超過が発生して
-- 精算に回る経路が無かった。拒否をやめて記録する側に替える。
--
-- ## テナント列を持たせない
--
-- ★**ライセンスは配備単位である。** license_info（migration 190）に tenant_id は
-- 無く、agent_limit は配備に 1 つ。license.GetUsage の数え上げもテナントで
-- 絞らない。だから観測もテナントで分けない —— 分けると、**上限自身が持って
-- いない精度を捏造する**ことになる。
--
-- この表に tenant_id を置くと、RLS の方針が必要になるうえ（全テナントから
-- 読める表を作らないためのゲートがある）、書き手は配備全体の数を 1 つの
-- テナントに帰属させることになり、多テナント配備では**嘘の内訳**になる。
-- テナントごとの課金が入るときは、license_info 側を先にテナント化すること。
--
-- ## 精算の式は焼き込まない
--
-- §7.2 は「超過分」の測り方を書いていない。月のピークか、日ごとの平均か、
-- 月末の一時点かで請求額は変わるが、それは契約の判断である。だからこの表は
-- **日ごとの観測**だけを持ち、どの式でも後から計算できるようにしてある。
--
--   SELECT MAX(overage) FROM seat_usage_daily WHERE to_char(day,'YYYY-MM') = '2026-11';
--   SELECT AVG(overage) FROM seat_usage_daily WHERE to_char(day,'YYYY-MM') = '2026-11';
--
-- ## 1 日 1 行で、その日のピークを持つ
--
-- 観測は 1 時間ごとなので 1 日に何度も書く。上書きだと「最後に見た値」になり、
-- 日中の超過が消える（朝 100 台・昼に退役して夕方 40 台なら、その日の超過が
-- 0 と記録されて請求から丸ごと落ちる）。GREATEST で押し上げる。

CREATE TABLE IF NOT EXISTS seat_usage_daily (
    id              BIGSERIAL PRIMARY KEY,
    day             DATE        NOT NULL UNIQUE,
    agents_active   INTEGER     NOT NULL,
    agent_limit     INTEGER     NOT NULL,
    -- 超過分。agent_limit = 0 は無制限なので常に 0。
    overage         INTEGER     NOT NULL,
    first_observed  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_observed   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 超過した日だけを拾う問い合わせ用。
CREATE INDEX IF NOT EXISTS idx_seat_usage_daily_overage
    ON seat_usage_daily (day) WHERE overage > 0;

COMMENT ON TABLE seat_usage_daily IS
    '契約台数の日ごとの観測（その日のピーク）。利用規約 §7.2 の翌月精算の根拠。配備単位（ライセンスがテナント単位ではないため）。精算の式は billing 側が選ぶ';
COMMENT ON COLUMN seat_usage_daily.overage IS
    'その日のピークの超過分（agents_active - agent_limit、下限 0）。agent_limit=0 は無制限なので常に 0';
