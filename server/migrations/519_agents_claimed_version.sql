-- 519: 未認証のハートビートが申告した版を「未検証の申告」として残す
--
-- #1430 で、移行モードの未認証ハートビートが申告した身元（hostname / IP /
-- 版 / OS）を**捨てる**ようにした。なりすましで端末の行を書き換えられない
-- ようにするためで、そこは変えない。
--
-- ところが捨てた結果、**画面の版が実体と食い違ったまま誰にも分からなく
-- なった**。2026-10-06 の実測:
--
--   * WIN-ENDPOINT-01 は 1.4.25 を稼働（実体 22571a29…、プロセス PID 3744、
--     `--version` も v1.4.25）。それでも agents.agent_version は 1.4.21
--   * api は 90 分で 182 回「未認証の要求が申告した身元の値を無視しました」
--     を出していたが、**WARN がログに出るだけ**で、食い違いを測る系列が無い
--
-- 端末は gRPC のハートビート（mTLS で認証済み）を先に試し、失敗すると REST に
-- 落ちる（agent/internal/heartbeat の FallbackSender）。落ちた理由は端末側で
-- DEBUG でしか出ないので、運用の既定（info）では見えない。つまり
-- **「版が古い」ことも「なぜ古いか」も、どちらも観測できなかった。**
--
-- そこで申告を捨てるのをやめ、**信用しないまま記録する**。
-- `agent_version` は従来どおり認証済みの経路（mTLS gRPC のハートビート、
-- または秘密値を提示した REST）だけが書く。この列は表示と計測のための
-- 「申告されただけの値」で、真正性を一切主張しない。
--
--   claimed_agent_version     申告された版（未検証）。長さは呼び出し側で 64 文字に切る
--   claimed_agent_version_at  その申告を受けた時刻
--
-- 食い違い（claimed <> agent_version）の台数は
-- edr_agent_version_claim_unverified で出し、30 分続いたらアラートにする。

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS claimed_agent_version    TEXT,
    ADD COLUMN IF NOT EXISTS claimed_agent_version_at TIMESTAMPTZ;

COMMENT ON COLUMN agents.claimed_agent_version IS
    '未認証のハートビートが申告した版。真正性は無い。agent_version の代わりに使わないこと（migration 519）';
COMMENT ON COLUMN agents.claimed_agent_version_at IS
    'claimed_agent_version を受けた時刻（migration 519）';

-- 食い違っている行だけを引く問い合わせのための部分インデックス。
-- 全行の 1 割も該当しない想定なので、部分で足りる。
CREATE INDEX IF NOT EXISTS idx_agents_version_claim_mismatch
    ON agents (id)
    WHERE claimed_agent_version IS NOT NULL
      AND claimed_agent_version <> COALESCE(agent_version, '');
