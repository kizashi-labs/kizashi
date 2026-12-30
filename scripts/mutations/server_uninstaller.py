#!/usr/bin/env python3
"""管理画面のインストーラで入れた端末を消すスクリプトが、効いていることを確かめる。

対象:
  server/internal/api/handlers/installer_uninstall_test.go

2026-10-14 まで、/admin/installer で入れた端末（/opt/edr-agent・/etc/edr-agent、
C:\\Program Files\\EDR Agent）には消す手段が無かった。deploy/install/uninstall.sh は
別の配置を見ていて、流すとサービスだけ外れて実体と設定（証明書と鍵）が残った。

検査は生成したスクリプトを実際に bash で流す（Linux のみ）。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

UN = 'server/internal/api/handlers/installer_uninstall.go'
IN = 'server/internal/api/handlers/installer_linux_script.go'
WI = 'server/internal/api/handlers/installer_handler.go'

CASES = [
    (UN, '      2) echo "[!] アンインストールパスワードが違うため中止しました。この試行はサーバに通報されました"; exit 2 ;;\n',
         '      2) echo "[!] アンインストールパスワードが違うため中止しました。この試行はサーバに通報されました" ;;\n',
     '保護に断られても進む（パスワードを知らなくても消せる）'),
    (UN, '         exit 3 ;;\n',
         '         ;;\n',
     '保護を判定できなくても進む（壊れた材料がパスワードより安い抜け道になる）'),
    (UN, '-config "$CONFIG_PATH" -verify-uninstall </dev/null\n',
         '-config "$CONFIG_PATH" -verify-uninstall\n',
     'エージェントに標準入力を渡す（curl | bash ではスクリプトの残りを食べる）'),
    # 置いていない変異: 端末から聞いたパスワードを export しない。効くのは
    # read -rsp で聞いた経路だけで、そこは制御端末が無いと通らない。検査は
    # Setsid で端末から切り離して流すので、この経路は確かめられない
    # （環境変数で渡す経路は、親の環境がそのまま子に届くので export の有無で変わらない）。
    (UN, '        echo "    パスワードを聞ける端末が無いので、環境変数 EDR_UNINSTALL_PASSWORD で渡してください"\n        exit 2\n',
         '        echo "    パスワードを聞ける端末が無いので、環境変数 EDR_UNINSTALL_PASSWORD で渡してください"\n',
     '保護がある端末で、パスワード無しのまま進む'),
    (UN, '    echo "[!] 確認を聞ける端末がありません。--yes を付けて実行してください"\n    exit 1\n',
         '    echo "[!] 確認を聞ける端末がありません。--yes を付けて実行してください"\n',
     '確認できないまま消す'),
    (UN, 'rm -rf "$INSTALL_DIR" "$CONFIG_DIR"\n',
         'rm -rf "$INSTALL_DIR"\n',
     '設定（ID・証明書・鍵）を残す'),
    (UN, '  rm -rf "$LOG_DIR"\n',
         '',
     '--purge でもログを残す'),
    (UN, '  rm -f /etc/systemd/system/edr-watchdog.service /etc/systemd/system/edr-agent.service\n',
         '',
     'unit を残す（次の起動で消した実体を起こそうとする）'),
    (UN, 'INSTALL_DIR="/opt/edr-agent"\nBINARY_NAME',
         'INSTALL_DIR="/opt/edr"\nBINARY_NAME',
     'アンインストーラだけ置き場を変える（インストーラと食い違う）'),
    (UN, '      echo "    deploy/install/install.sh で入れた端末は deploy/install/uninstall.sh、パッケージは apt / dnf で消します"\n      exit 4\n',
         '      echo "    deploy/install/install.sh で入れた端末は deploy/install/uninstall.sh、パッケージは apt / dnf で消します"\n',
     '別の入れ方の unit でも止めて外す（そちらのエージェントが監督者を失う）'),
    (UN, '! grep -q -- "$INSTALL_DIR/" "$frag"; then',
         '! grep -q -- "/" "$frag"; then',
     'unit がこの置き場を指すかを見ない'),
    (UN, '    if ($svcPath -and ($svcPath.IndexOf($InstallDir, [StringComparison]::OrdinalIgnoreCase) -lt 0)) {',
         '    if ($false) {',
     'Windows で別の入れ方のサービスでも止める'),
    # 置いていない変異: -help の出力を変数に取らず `| grep -q` に戻す。SIGPIPE で
    # 読み違えるのは grep が先に終わったときだけで、出力の短い偽物では起きない。
    (IN, 'CONFIG_DIR="/etc/edr-agent"\nCONFIG_PATH',
         'CONFIG_DIR="/etc/edr-agent2"\nCONFIG_PATH',
     'インストーラだけ置き場を変える（アンインストーラが追随しない）'),
    (WI, '"$SvcName      = \\"EDRWatchdog\\"\\n" +',
         '"$SvcName      = \\"EDRWatchdog2\\"\\n" +',
     'Windows のインストーラだけサービス名を変える'),
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    # -run から検査を落とすと、それが見ている変異が生き残ります。
    cmd=['go', 'test', '-count=1', '-run', 'TestUninstaller|TestWindowsUninstaller',
         './internal/api/handlers/'],
    cwd='server',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
