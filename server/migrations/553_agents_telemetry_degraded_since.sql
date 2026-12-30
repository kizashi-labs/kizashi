-- 553_agents_telemetry_degraded_since.sql
--
-- センサーの劣化（telemetry_mode が poll / failed）が**いつから続いているか**。
--
-- telemetry_mode は最後のハートビートの値 1 つしか持たない。劣化アラート
-- （scheduler/agent_health_alerter.go）は 5 分ごとにその瞬間の値を読むので、
-- **ok と failed を行き来する端末は、判定の瞬間しだいで鳴ったり鳴らなかったり
-- する。** 2026-11-16 の ENDPOINT-01 がそれだった: memscan が走査の途中で終わった
-- プロセス（87）を「断られた」に数え、周期ごとに failed と ok を往復していた
-- （10:41Z ok / 10:51Z failed / 12:12Z failed / 12:17Z ok）。
--
-- 劣化に入った時刻を持たせ、続いている間は保ち、劣化でなくなったら消す
-- （store.UpdateTelemetryMode）。アラートは 30 分続いたものだけを鳴らす。
--
-- 既に劣化している端末は、適用の時刻から数え始める（それより前は分からない）。

ALTER TABLE agents ADD COLUMN IF NOT EXISTS telemetry_degraded_since TIMESTAMPTZ;

UPDATE agents
   SET telemetry_degraded_since = NOW()
 WHERE telemetry_mode IN ('poll', 'failed')
   AND telemetry_degraded_since IS NULL;
