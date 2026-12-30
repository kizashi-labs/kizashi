-- 収集の切り替え（プロセス / ファイル / レジストリ）を policies に足す。
--
-- 台帳 P5-43 の「消えた意図」の移植。プロファイル機能（#2136 で畳んだ）は
-- process / file / registry の切り替えを持っていたが、policies には
-- monitor_network / monitor_dns しか無く、**サーバから言う手段が無かった**。
-- 端末側には読み手が在る（走査で確認）。
--
-- ★**既定は TRUE。** 既存の行に FALSE が入ると、**次のポリシー配布で
-- プロセス収集が止まる**。いまの端末は 3 つとも収集しているので、
-- 「既定＝いまの状態」にする。
ALTER TABLE agent_policies ADD COLUMN IF NOT EXISTS monitor_process  BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE agent_policies ADD COLUMN IF NOT EXISTS monitor_file     BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE agent_policies ADD COLUMN IF NOT EXISTS monitor_registry BOOLEAN NOT NULL DEFAULT TRUE;
