-- 577_agents_self_memory_ceiling.sql
--
-- エージェント**自身の**メモリ上限の状態（P5-45）。
--
-- memory_usage_mb / total_memory_mb は**端末の**メモリで、これとは別物。
-- ここに入るのは resource.Throttle が持つ値 —— エージェントが自分のメモリを
-- 上限（既定 150MB、ポリシーで変えられる）と比べた結果である。
--
-- 1.4.55 から、上限を超え続けていることは 300 秒ごとの資源の行
-- （`mem_over_limit_s` / `mem_over_limit_sustained`）に出るが、**それは端末の
-- ログにしか無かった。** RHEL 機（ip-10-0-0-11）は 2026-11-21〜12-02 の
-- 12 日間ずっと上限を超え、10 秒ごとに GC を強制していたが、サーバからは
-- 何も見えず、気づいたのは人が端末のログを読んだからだった。
--
-- ハートビート（gRPC は x-mem-* のメタデータ、REST は JSON の項目）で受け、
-- 健全性アラータ（scheduler/agent_health_alerter.go）が数えて鳴らす。
--
-- NULL は「報告が無い」（この列より前の版）。false（＝超えていない）とは
-- 別に扱うので、既定値は置かない。

ALTER TABLE agents ADD COLUMN IF NOT EXISTS mem_limit_mb             BIGINT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS mem_over_limit_s         BIGINT;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS mem_over_limit_sustained BOOLEAN;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS mem_reported_at          TIMESTAMPTZ;

-- ★ingestion は列単位の権限で書く（migration 560）。gRPC のハートビートが
-- この 4 列を UPDATE するので、足さないと `permission denied for table agents`
-- (42501) で**ハートビートの保存ごと**失敗する（565 と同じ形）。
GRANT INSERT (mem_limit_mb, mem_over_limit_s, mem_over_limit_sustained, mem_reported_at) ON agents TO edr_ingest;
GRANT UPDATE (mem_limit_mb, mem_over_limit_s, mem_over_limit_sustained, mem_reported_at) ON agents TO edr_ingest;
