-- agents.machine_id — 同じ物理ホストの世代を繋ぐための印（台帳 P4-36）。
--
-- **何を直すのか。** 再インストールすると agent の設定と証明書が消えるので、
-- 端末は自分の旧 ID を名乗れず、サーバは新しい UUID を振る。同じ 1 台が複数行に
-- 割れ、退役扱いになった行のアラートは #2040・#2059 以降どの読み手も出さない。
-- 実測 (2026-11-23、検証 EC2): 1 台の Windows 機が 3 行で、退役 6 行が抱える
-- 「誰にも見えない open」が 9,674 件あった。
--
-- ★**UNIQUE を付けない。** クローンした AMI では machine id が一致する
-- （Windows の MachineGuid は sysprep を通さなければ複製される）。一意にすると
-- **別の端末の登録が失敗する**。この列は「同じ物理ホストらしい」という印で、
-- 同一性の証明ではない。
--
-- ★**この列で ID を統合しない。** 旧 ID を引き継ぐ案は退けた。誤りを防ぐ条件
-- 「古い行が応答を絶っていること」が、実測した再登録の形（前の行の最終応答の
-- 18〜35 秒後。このプラットフォームの `online` の定義は「last_seen が 5 分以内」）
-- では**直したい場面でちょうど効かない**ため。経緯は docs/debt/P4.md の P4-36。
--
-- 値は OS の識別子の SHA-256（小文字 16 進）で、生の識別子は入らない
-- （agent/internal/machineid）。読めない端末は NULL のまま —— 異常ではない。

ALTER TABLE agents ADD COLUMN IF NOT EXISTS machine_id TEXT;

-- 世代を引く索引。NULL は引かないので部分索引にする（指紋を送らない旧版の
-- 端末が大半を占めるあいだ、索引を小さく保つ）。
CREATE INDEX IF NOT EXISTS idx_agents_machine_id
    ON agents (machine_id)
    WHERE machine_id IS NOT NULL;

COMMENT ON COLUMN agents.machine_id IS
    '同じ物理ホストの世代を繋ぐ印。OS の machine id の SHA-256。UNIQUE ではない（クローンで一致する）。ID の統合には使わない。台帳 P4-36';

-- ★**ingestion は列単位の権限で書く。** `agents` への INSERT / UPDATE は
-- migration 560 が**列を名指しで** GRANT しているので、列を足しただけでは
-- `edr_ingest` が書けず、登録が
--   `permission denied for table agents (SQLSTATE 42501)` で失敗する。
--
-- ★**「表ごと」ではなく「表」と出る。** 列単位の権限が足りないときも
-- PostgreSQL は `permission denied for table` と言うので、**列の付け足しが
-- 原因だと読み取りにくい**。
--
-- 実測 (2026-11-24): この GRANT を忘れて `cmd/ingestion` の
-- `TestEnrollAndRenewThroughTheSigner` が落ちた。**DB の要る試験なので、
-- DB の無い手元では skip されて気づけない。**
GRANT INSERT (machine_id) ON agents TO edr_ingest;
GRANT UPDATE (machine_id) ON agents TO edr_ingest;
