-- 端末で起きたテレメトリの欠落の、最後に届いた累計（2026-12-13）。
--
-- agent はハートビートのメタデータ x-events-dropped で「起動してからの累計」を
-- 送り、ingestion は前回との差分を edr_agent_events_dropped_total{reason} に
-- 足す（ingestion/events_dropped_md.go）。
--
-- ★**前回の累計を ingestion のメモリではなくここに置く。** ingestion は複数台で
-- 動きうる（Helm の既定は 2 台）。メモリに持つと台ごとに別の基準になり、端末が
-- 別の台へ繋ぎ直すたびに同じ欠落をもう 1 度数える（Codex の指摘）。行を
-- 1 文で読み替える（UPDATE … RETURNING）ので、どの台が受けても同じ基準から
-- 差分を取る。
--
-- NULL は「まだ基準が無い」。その回は数えずに基準にする（ingestion を入れ替えた
-- 直後に過去の欠落を数え直さないため）。'{}' は「欠落 0」。

ALTER TABLE agents ADD COLUMN IF NOT EXISTS events_dropped    JSONB;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS events_dropped_at TIMESTAMPTZ;

-- ★ingestion は列単位の権限で書く（migration 560 / 577 と同じ形）。足さないと
-- ハートビートの保存が `permission denied for table agents` (42501) で落ちる。
GRANT INSERT (events_dropped, events_dropped_at) ON agents TO edr_ingest;
GRANT UPDATE (events_dropped, events_dropped_at) ON agents TO edr_ingest;
