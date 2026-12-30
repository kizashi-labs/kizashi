#!/usr/bin/env python3
"""mTLS の秘密鍵（agent.key）が、置き場所の ACL を継承して誰にでも読める形に戻らないこと。

対象:
  agent/internal/keyfile/keyfile.go
  agent/internal/keyfile/keyfile_windows.go
  agent/internal/keyfile/keyfile_other.go
  agent/internal/enrollment/enrollment.go       （登録で鍵を書く経路）
  agent/internal/transport/grpc_client.go       （証明書の更新で鍵を書き直す経路）
  agent/internal/agentauth/agentauth.go         （REST の秘密値 agent.token を書く経路）

2026-09-29、検証 Windows 端末 2 台（ENDPOINT-01・ENDPOINT-02）で、手で作った
C:\\edr-certs\\agent.key を BUILTIN\\Users が読めた。鍵は 0600 で書いていたが、
**Windows では 0600 が効かず、ディレクトリの ACL を継承する。**

**Windows でしか殺せない変異があります。** DACL を実際に付けて読み戻す検査は
`//go:build windows` なので、Linux では走りません。Windows で走らせたときだけ
WINDOWS_CASES を足します（Linux で足すと、走っていない検査の「SURVIVED」が並ぶ
だけです）。Windows では:

    python scripts/mutations/key_dacl.py

置いていない変異:

  `keySecurityDescriptor` が昇格していない実行に本人の SID を足す分岐を外す
  変異は置いていません。外すと昇格していない `go test` が自分の書いた鍵を
  読めなくなり、鍵を読み戻す検査が落ちます —— ただし管理者として走らせると
  （Administrators で読めるので）生き残ります。どちらで走らせたかで結果が変わる変異は、
  判定になりません。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

K = 'agent/internal/keyfile/keyfile.go'
W = 'agent/internal/keyfile/keyfile_windows.go'
O = 'agent/internal/keyfile/keyfile_other.go'
E = 'agent/internal/enrollment/enrollment.go'
T = 'agent/internal/transport/grpc_client.go'
A = 'agent/internal/agentauth/agentauth.go'

CASES = [
    # ── 付ける DACL の中身（全 OS で見られる） ────────────────────────────
    (K, 'const keySDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"',
        'const keySDDL = "D:(A;;FA;;;SY)(A;;FA;;;BA)"',
     'DACL の保護（P）を外す（ディレクトリの継承が鍵に混ざります）'),
    (K, 'const keySDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"',
        'const keySDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"',
     'Users に読み取りを与える'),
    (K, 'const keySDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)"',
        'const keySDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"',
     'ACE に継承用のフラグ（OI/CI）を付ける'),

    # ── 鍵を書く経路が keyfile を通ること ──────────────────────────────────
    # import を未使用にするとビルドが落ちるだけ（NOT-A-KILL）なので、参照は残す。
    (E, '\tif err := keyfile.WriteAtomic(path, keyPEM); err != nil {',
        '\tif err := func() error { _ = keyfile.WriteAtomic; return WriteFileAtomic(path, keyPEM, 0o600) }(); err != nil {',
     '登録で作る鍵を、ACL を継承する WriteFileAtomic で書く（修正前の形）'),
    (T, '\tif err := keyfile.WriteAtomic(cfg.Server.ClientKey, keyPEM); err != nil {',
        '\tif err := func() error { _ = keyfile.WriteAtomic; return atomicWrite(cfg.Server.ClientKey, keyPEM, 0600) }(); err != nil {',
     '更新で書き直す鍵を、ACL を継承する atomicWrite で書く（修正前の形）'),
    (A, '\tif err := keyfile.WriteAtomic(p, []byte(tok)); err != nil {',
        '\tif err := func() error { _ = keyfile.WriteAtomic; return os.WriteFile(p, []byte(tok), 0o600) }(); err != nil {',
     'agent.token を、ACL を継承する os.WriteFile(0600) で書く（修正前と同じ弱さ）'),
]

# Linux・macOS: 0600 のまま作ること。
UNIX_CASES = [
    (O, '\treturn os.CreateTemp(dir, prefix+"*")',
        '\tf, err := os.CreateTemp(dir, prefix+"*")\n'
        '\tif err == nil {\n\t\terr = f.Chmod(0o644)\n\t}\n\treturn f, err',
     '一時ファイルを誰でも読めるモードで作る'),
]

# Windows でしか走らない検査が殺す変異。
WINDOWS_CASES = [
    (W, '\t\th, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa,',
        '\t\th, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil,',
     '一時ファイルを作るときに DACL を渡さない（ディレクトリの ACL を継承します）'),
    (W, '\tif err := restrict(path); err != nil {',
        '\tif err := error(nil); err != nil {',
     '起動時に、既に置かれた広い鍵を絞らない'),
]

if os.name == 'nt':
    CASES += WINDOWS_CASES
else:
    CASES += UNIX_CASES

RUN = ('TestKeySDDL_IsProtectedAndOnlySystemAndAdministrators|'
       'TestEveryPrivateKeyWriterUsesKeyfile|'
       'TestWriteAtomic_WritesAndReplaces|'
       'TestWriteAtomic_UsersCannotReadKeyInUsersReadableDir|'
       'TestWriteAtomic_ReplacingBroadKeyLeavesPrivateKey|'
       'TestAudit_RestrictsExistingBroadKeyWhenElevated|'
       'TestLoadOrCreateKey_KeyIsPrivateInUsersReadableDir|'
       'TestRenewCertificate_KeyIsPrivateInUsersReadableDir|'
       'TestSaveFile_TokenIsPrivateInUsersReadableDir|'
       'TestSave_TokenIsPrivateInUsersReadableDir')

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run', RUN,
         './internal/keyfile/', './internal/enrollment/', './internal/transport/',
         './internal/agentauth/'],
    cwd='agent',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
