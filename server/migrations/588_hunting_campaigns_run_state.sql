-- 588_hunting_campaigns_run_state.sql
--
-- 脅威ハンティングのキャンペーンの実行を、要求を待たせずに裏で走らせる（台帳 P3-6）。
--
-- 以前は POST /threat-hunting/campaigns/:id/run が、束ねたハントを順に数え終わる
-- まで返らなかった。31 日窓ではハント 1 本に約 100 秒かかる（2026-12-09、検証 EC2
-- で実測: 99.9 秒・101.2 秒）。同梱の nginx は /api/ を 60 秒で切り、切られると
-- 要求の ctx が取り消されて何も記録されない。
--
-- いまは要求で「実行中」の印を取って 202 で返し、数えるのは裏で行う。
--
--   run_started_at   実行を受け付けた時刻。走っていなければ NULL
--   run_deadline_at  これまでに終わるはずの時刻（ハント数 × 2 分 ＋ 1 分）。
--                    過ぎても印が残っていれば、実行は途中で止まった（api の
--                    再起動など）とみなし、次の実行を受け付ける
--   run_error        最後の実行が結果を記録できずに終わった理由
ALTER TABLE hunting_campaigns
    ADD COLUMN IF NOT EXISTS run_started_at  TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS run_deadline_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS run_error       TEXT;
