-- SAM Database Access が PowerShell の起動で発火し、端末を自動隔離していた
--
-- ## 何が起きたか
--
-- migration 014 で入れたこのルールは `TargetFilename|contains` で書かれている:
--
--     TargetFilename|contains:
--         - '\Windows\System32\config\SAM'
--         - '\Windows\System32\config\SYSTEM'
--         - '\Windows\System32\config\SECURITY'
--
-- `contains` なので、**`config\systemprofile\` が `config\SYSTEM` に一致する。**
-- `C:\Windows\System32\config\systemprofile\` は SYSTEM アカウントのユーザー
-- プロファイルで、PowerShell が起動するたびに書き込まれる。検証EC2 で実際に
-- 出ていたのは全部これだった:
--
--     C:\Windows\System32\config\systemprofile\AppData\Local\Microsoft\
--     Windows\PowerShell\StartupProfileData-NonInteractive
--
-- **level: critical → severity 9。** これは自動隔離の閾値 (AUTO_ISOLATE_MIN_SEVERITY
-- 既定 9) にちょうど届く。つまり **PowerShell が動くたびに端末が隔離され得た。**
--
-- ## 実際に隔離された
--
-- 検証EC2 の実測 (2026-08-30):
--
--     WIN-ENDPOINT-03   5,328 件
--     WIN-ENDPOINT-01   2,048 件   毎日 50〜60 件のペース
--
-- ENDPOINT-01 では 2026-08-26 10:20 と 08-27 13:34 に、このアラートを起点として
-- 自動修復エンジンが isolate を送っている（どちらも response_actions に
-- `timeout` で残る）。**8/26 の隔離コマンドの 43 分後に、その端末からの
-- イベントが完全に途絶えた。** timeout は「結果が返らないまま期限切れ」で
-- あって「実行されなかった」ではないので、端末側で隔離が適用され、ack を
-- 返せなくなったと読むのが素直。**サーバから unisolate を送っても、通信が
-- 遮断されていれば届かない。**
--
-- ## 直し方
--
-- `contains` を `endswith` にする。攻撃者が狙うのはハイブ本体
-- (`...\config\SAM`) であって、その名前で始まる別のディレクトリではない。
-- endswith なら `config\systemprofile\...` は一致しない。
--
-- SAM.LOG1 / SAM.LOG2 のような派生も攻撃に使われることはあるが、それは
-- 別の指標で捉えるべきで、**ここを広げたままにする理由にはならない。**
-- 広いままだと、本物の SAM アクセスが毎日 50 件の PowerShell に埋もれる。

UPDATE rules
   SET content = replace(content, 'TargetFilename|contains:', 'TargetFilename|endswith:'),
       updated_at = NOW()
 WHERE name = 'SAM Database Access'
   AND type = 'sigma'
   AND content LIKE '%TargetFilename|contains:%'
   AND content LIKE '%config\SYSTEM%';

-- 同じ書き方をしている LSASS のルール (migration 014 の直前の行) は
-- `\lsass.exe` のように末尾が固定されているので contains のままで実害が無い。
-- ここでは触らない。
