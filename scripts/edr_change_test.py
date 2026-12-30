#!/usr/bin/env python3
"""deploy/scripts/edr-change.sh（検証 EC2 の変更記録）の約束を留める。

この道具が壊れたときにいちばん高くつくのは、**書いたつもりで書いていない**
ことと、**秘匿値を記録に書いてしまう**ことです。前者は「記録に無い＝
変わっていない」という読み違いをそのまま生み、後者は追記専用のファイルに
残るので消せません。

`python3 scripts/edr_change_test.py` で走ります（Linux の bash 4.3 以上）。
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import urllib.parse

# **手元（Windows の cp932）でも読める形で出す。** 既定のままだと日本語の
# 書き出しで UnicodeEncodeError になり、**検査の中身ではなく環境のせいで落ちる**
# （通ったのに非ゼロで終わるので「手元で回したら赤だった」と読めてしまう）。
#
# ★**共通モジュールに出せない。** CI は `python3 -I` で流すので、兄弟モジュールの
#   import が通らない（`-I` は `-P` を含む。実測 2026-11-16: ModuleNotFoundError）。
#   この 6 行の重複はそのための形である。まとめないこと。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, 'deploy', 'scripts', 'edr-change.sh')
# Windows では素の 'bash' が WSL の bash.exe（System32）に解決されるので、PATH から引く。
BASH = shutil.which('bash') or 'bash'

# docker の代役。状態ファイルの中身をイメージとして返し、
# 「コマンドを実行すると状態が変わる」を再現する。呼ばれた引数は全部控える。
#
# ★**`ps` には答えない。** 一覧は Engine API から読む（下の FAKE_ENGINE）。検証 EC2 の
# 自分の EDR が `docker ps` を「Container and Orchestration Discovery」として鳴らす
# ので、道具はこれを起動しない（2026-12-15 実測）。戻れば一覧が空になり、下の試験が落ちる。
FAKE_DOCKER = textwrap.dedent('''\
    #!/usr/bin/env bash
    st="$FAKE_STATE"
    echo "$*" >>"$FAKE_CALLS"
    case "$1" in
      ps) exit 0 ;;
      inspect)
        if [[ "$*" == *"StartedAt}} {{.Name}}"* ]]; then
          # docker inspect と同じく、渡した名前ごとに 1 行（渡した順）。
          shift 3
          for n in "$@"; do echo "2099-01-01T00:00:00.123Z /$n $(cat "$st")"; done
          exit 0
        fi
        echo "$(cat "$st")@0123456789ab running 起動2099-01-01T00:00:00.5Z"; exit 0 ;;
    esac
    exit 0
''')

# Docker Engine API の代役（unix ソケット）。GET /containers/json の query を控え、
# label フィルタに応じて返す。docker ps と同じく新しい順。
#   kizashi-api : compose の api。--link の別名（/other/kizashi-api）も持つ
#   only          : 別名しか無い形（docker CLI は全部を , で繋ぐ）
FAKE_ENGINE = textwrap.dedent('''\
    import http.server, json, os, socketserver, sys, urllib.parse

    CONTAINERS = [
        {"Id": "c1" + "0" * 62, "Names": ["/kizashi-api", "/other/kizashi-api"],
         "Labels": {"com.docker.compose.service": "api"}},
        {"Id": "c2" + "0" * 62, "Names": ["/x/only", "/y/only"], "Labels": {}},
    ]

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            with open(os.environ["CALLS"], "a") as f:
                f.write(self.path + "\\n")
            u = urllib.parse.urlparse(self.path)
            if u.path != "/containers/json":
                self.send_response(404); self.end_headers(); return
            q = urllib.parse.parse_qs(u.query)
            out = CONTAINERS
            for lab in json.loads(q.get("filters", ["{}"])[0]).get("label", []):
                k, _, v = lab.partition("=")
                out = [c for c in out if c["Labels"].get(k) == v]
            body = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a):
            pass

    class S(socketserver.UnixStreamServer):
        def get_request(self):
            req, _ = super().get_request()
            return req, ("local", 0)

    S(sys.argv[1], H).serve_forever()
''')


class EdrChange(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.log = os.path.join(d, 'changes.log')
        self.repo = os.path.join(d, 'repo')
        self.dl = os.path.join(d, 'downloads')
        os.makedirs(self.repo)
        os.makedirs(self.dl)
        bindir = os.path.join(d, 'bin')
        os.makedirs(bindir)
        fake = os.path.join(bindir, 'docker')
        with open(fake, 'w', newline='\n') as f:
            f.write(FAKE_DOCKER)
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
        self.state = os.path.join(d, 'state')
        with open(self.state, 'w') as f:
            f.write('img:old')
        self.docker_calls = os.path.join(d, 'docker-calls')
        self.api_calls = os.path.join(d, 'api-calls')
        self.sock = os.path.join(d, 'docker.sock')
        srv = os.path.join(d, 'engine.py')
        with open(srv, 'w', newline='\n') as f:
            f.write(FAKE_ENGINE)
        self.srv = subprocess.Popen([sys.executable, srv, self.sock],
                                    env=dict(os.environ, CALLS=self.api_calls))
        for _ in range(100):
            if os.path.exists(self.sock):
                break
            time.sleep(0.05)
        self.env = dict(os.environ,
                        PATH=bindir + os.pathsep + os.environ['PATH'],
                        EDR_CHANGE_LOG=self.log, EDR_CHANGE_REPO=self.repo,
                        EDR_CHANGE_DOWNLOADS=self.dl, EDR_CHANGE_VIA='test',
                        FAKE_STATE=self.state, FAKE_CALLS=self.docker_calls,
                        DOCKER_HOST='unix://' + self.sock)
        self.env.pop('SSH_CLIENT', None)

    def tearDown(self):
        self.srv.kill()
        self.srv.wait()
        self.tmp.cleanup()

    def calls(self, path):
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return f.read().splitlines()

    def run_tool(self, *args, check=True):
        p = subprocess.run([BASH, TOOL, *args], env=self.env,
                           capture_output=True, text=True)
        if check and p.returncode != 0:
            self.fail(f'exit {p.returncode}: {p.stderr}')
        return p

    def start_log(self):
        # init は root と chattr を要するので、先頭行だけ同じ形で置く。
        with open(self.log, 'w') as f:
            f.write('2000-01-01T00:00:00Z\tby=t\tvia=test\ttarget=log:x\tchange=記録を開始\n')

    def lines(self):
        with open(self.log) as f:
            return f.read().splitlines()

    def test_by_is_required(self):
        self.start_log()
        for by in ([], ['--by', ''], ['--by', '  ']):
            p = self.run_tool('add', *by, '--target', 'x', '--change', 'a → b', check=False)
            self.assertEqual(p.returncode, 2, p.stderr)
        self.assertEqual(len(self.lines()), 1)

    def test_missing_log_is_loud_not_silent(self):
        # 記録ファイルが無いときに黙って成功すると「記録に無い＝変わっていない」になる。
        p = self.run_tool('add', '--by', 's', '--target', 'x', '--change', 'a → b', check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('記録されていません', p.stderr)

    def test_one_line_per_change_and_fields_are_flattened(self):
        self.start_log()
        self.run_tool('add', '--by', 'sess\tA', '--target', 'sg:sg-1:22',
                      '--change', '0.0.0.0/0 →\n1.2.3.4/32', '--undo', 'revoke', '--why', 'w')
        last = self.lines()[-1].split('\t')
        self.assertRegex(last[0], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        self.assertEqual(last[1:5], ['by=sess A', 'via=test', 'target=sg:sg-1:22',
                                     'change=0.0.0.0/0 → 1.2.3.4/32'])
        self.assertEqual(last[5:], ['undo=revoke', 'why=w'])

    def test_env_diff_masks_secrets(self):
        self.start_log()
        with open(os.path.join(self.repo, '.env.bak-x'), 'w') as f:
            f.write('SERVER_URL=https://old:8080\nJWT_SECRET=aaaaaaaa\nPOSTGRES_PASSWORD=p1\n'
                    'DATABASE_URL=postgres://edr:hun@ter2@db/edr\nKEEP=1\nGONE=x\n')
        with open(os.path.join(self.repo, '.env'), 'w') as f:
            f.write('# c\nSERVER_URL="https://new:443"\nJWT_SECRET=bbbbbbbb\nPOSTGRES_PASSWORD=p2long\n'
                    'DATABASE_URL=postgres://edr:hun@ter3@db2/edr\nKEEP=1\nNEWKEY=v\n')
        self.run_tool('env', '--by', 's', '--from', '.env.bak-x')
        body = '\n'.join(self.lines()[1:])
        for secret in ('aaaaaaaa', 'bbbbbbbb', 'p1', 'p2long', 'hun@ter2', 'hun@ter3',
                       'ter2', 'ter3'):
            self.assertNotIn(secret, body)
        self.assertIn('target=env:SERVER_URL\tchange=https://old:8080 → https://new:443', body)
        self.assertIn('undo=SERVER_URL=https://old:8080 に戻す', body)
        self.assertIn('target=env:JWT_SECRET\tchange=***(8文字) → ***(8文字)（値は変更、伏せ字）', body)
        self.assertIn('postgres://***@db/edr → postgres://***@db2/edr', body)
        self.assertIn('target=env:GONE\tchange=x → (削除)', body)
        self.assertIn('target=env:NEWKEY\tchange=(無し) → v', body)
        self.assertNotIn('env:KEEP', body)

    def test_a_path_at_sign_is_not_mistaken_for_credentials(self):
        # authority の外（最初の `/` より後ろ）の `@` は伏せる対象ではない。
        # 貪欲な `[^/]*@` がそこまで食べると、ホスト名が消える。
        self.start_log()
        with open(os.path.join(self.repo, '.env.bak-y'), 'w') as f:
            f.write('HOOK_URL=http://u:p@h/path@tail\n')
        with open(os.path.join(self.repo, '.env'), 'w') as f:
            f.write('HOOK_URL=http://u:p@h2/path@tail\n')
        self.run_tool('env', '--by', 's', '--from', '.env.bak-y')
        body = '\n'.join(self.lines()[1:])
        self.assertIn('http://***@h/path@tail → http://***@h2/path@tail', body)
        self.assertNotIn(':p@', body)

    def test_run_records_before_and_after_and_keeps_exit_code(self):
        self.start_log()
        p = self.run_tool('run', '--by', 's', '--service', 'api', '--',
                          'bash', '-c', f'echo img:new > {self.state}; exit 3', check=False)
        self.assertEqual(p.returncode, 3)
        last = self.lines()[-1]
        self.assertIn('target=svc:api', last)
        self.assertIn('change=img:old@0123456789ab running 起動2099-01-01T00:00:00Z → img:new@', last)
        self.assertIn('（コマンドは exit 3）', last)
        self.assertIn('undo=前のイメージ img:old@0123456789ab', last)

    def test_run_still_runs_when_log_is_missing(self):
        # 記録を書けなくても、包んだ作業は止めない。
        p = self.run_tool('run', '--by', 's', '--service', 'api', '--',
                          'bash', '-c', f'echo img:new > {self.state}', check=False)
        self.assertEqual(p.returncode, 0)
        with open(self.state) as f:
            self.assertEqual(f.read().strip(), 'img:new')
        self.assertIn('記録されていません', p.stderr)

    def test_dist_chains_from_previous_state(self):
        self.start_log()
        rj = os.path.join(self.dl, 'release.json')
        with open(rj, 'w') as f:
            f.write('{"version": "1.4.21", "signed_by": "alice", "artifacts": []}')
        self.run_tool('dist', '--by', 's')
        with open(rj, 'w') as f:
            f.write('{"version": "1.4.22", "artifacts": []}')
        self.run_tool('dist', '--by', 's')
        a, b = self.lines()[-2:]
        self.assertIn('change=(記録無し) → version=1.4.21 signed_by=alice', a)
        self.assertIn('sig=(署名無し)', a)
        self.assertIn('change=version=1.4.21 signed_by=alice', b)
        self.assertIn('→ version=1.4.22 signed_by=(無し)', b)

    # 配布物を dist 以外の target で記録した回があると、dist 行だけを前回値に
    # すると間の版を飛ばす。1.4.28〜1.4.30 は target=file:…/.staged/… で記録され、
    # 次の dist は 1.4.27 → 1.4.30 と書いた（2026-10-22）。
    def test_dist_mentions_records_under_other_targets(self):
        self.start_log()
        rj = os.path.join(self.dl, 'release.json')
        with open(rj, 'w') as f:
            f.write('{"version": "1.4.27", "artifacts": []}')
        self.run_tool('dist', '--by', 's')
        self.run_tool('add', '--by', 'o', '--target', f'file:{self.dl}/.staged/1.4.28/release.json',
                      '--change', '1.4.28 を置いた')
        # 本文が配布ディレクトリに触れていても、target が違えば数えない。
        self.run_tool('add', '--by', 'o', '--target', 'env:INGEST_IMAGE_TAG',
                      '--change', f'a → b（{self.dl} は不変）')
        with open(rj, 'w') as f:
            f.write('{"version": "1.4.30", "artifacts": []}')
        self.run_tool('dist', '--by', 's')
        last = self.lines()[-1]
        self.assertIn('change=version=1.4.27', last)
        self.assertIn('その後 dist 以外の記録 1 件', last)
        self.assertIn('.staged/1.4.28/release.json', last)
        self.assertIn('→ version=1.4.30', last)

    # dist 行が 1 つも無くても、配布に触れた記録があるなら「(記録無し)」とは書かない。
    # 1.4.26 は svc:api と svc:downloads で記録されていたのに、1.4.27 の dist は
    # 「(記録無し) →」と書いた（2026-10-15）。
    def test_dist_without_a_dist_line_does_not_claim_no_record(self):
        self.start_log()
        self.run_tool('add', '--by', 'o', '--target', 'svc:downloads', '--change', '1.4.26 を全台へ')
        with open(os.path.join(self.dl, 'release.json'), 'w') as f:
            f.write('{"version": "1.4.27", "artifacts": []}')
        self.run_tool('dist', '--by', 's')
        last = self.lines()[-1]
        self.assertNotIn('(記録無し)', last)
        self.assertIn('dist の行は無し。配布に触れた記録 1 件', last)
        self.assertIn('→ version=1.4.27', last)

    # ---- read の「記録どうしの突き合わせ」（.env のタグ → コンテナの入れ替え）----
    # 行の形は検証 EC2 の /var/log/edr-changes.log（2026-11-17〜18）から写した。

    def ago(self, minutes):
        t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)
        return t.strftime('%Y-%m-%dT%H:%M:%SZ')

    def put(self, minutes_ago, by, target, change):
        with open(self.log, 'a', encoding='utf-8', newline='\n') as f:
            f.write(f'{self.ago(minutes_ago)}\tby={by}\tvia=ssm\ttarget={target}\tchange={change}\n')

    def env_tag(self, minutes_ago, key, old, new, by='#1'):
        self.put(minutes_ago, by, f'env:{key}_IMAGE_TAG', f'{old} → {new}')

    def svc(self, minutes_ago, name, image, old, new, by='#1', start_old='2026-11-17T11:34:23Z'):
        img = f'ghcr.io/kizashi-labs/kizashi-{image}'
        self.put(minutes_ago, by, f'svc:{name}',
                 f'{img}:{old}@e559f0197e8b running 起動{start_old} → '
                 f'{img}:{new}@bcffa4ad93b9 running 起動{self.ago(minutes_ago)}')

    def section(self):
        out = self.run_tool('read', '--hours', '48').stdout
        a = out.index('== 記録どうしの突き合わせ')
        return out[a:out.index('== 同じ窓の痕跡')]

    def test_pending_tag_without_a_container_swap_is_flagged(self):
        # 2026-11-18 の形: タグだけ書き換わり、コンテナは入れ替わらない。
        self.start_log()
        self.env_tag(30, 'API', 'local-baed88f5', 'local-075daaaf')
        sec = self.section()
        self.assertIn('★書きかけ', sec)
        self.assertIn('API_IMAGE_TAG=local-075daaaf', sec)
        self.assertIn('svc:api', sec)

    def test_swap_right_after_the_tag_is_quiet(self):
        self.start_log()
        self.env_tag(30, 'INGEST', 'local-ee55ba9c', 'local-ae6130d7')
        self.svc(30, 'ingestion', 'server-ingest', 'local-ee55ba9c', 'local-ae6130d7')
        sec = self.section()
        self.assertNotIn('★', sec)
        self.assertIn('食い違いなし', sec)

    def test_within_grace_is_waiting_not_incomplete(self):
        self.start_log()
        self.env_tag(3, 'DETECT', 'local-a', 'local-b')
        sec = self.section()
        self.assertIn('入れ替え待ち（経過 3 分）', sec)
        self.assertNotIn('★', sec)

    def test_wrong_service_name_does_not_count_as_a_swap(self):
        # 11-17 の #1968 の形: compose のサービス名は ingestion なのに svc:ingest で記録し、
        # 「(コンテナ無し) → (コンテナ無し)（変化なし）」だった。名前で読むと入れ替えたように見える。
        self.start_log()
        self.env_tag(60, 'INGEST', 'local-5a72de39', 'local-ae8530c0', by='#1968')
        self.put(42, '#1968', 'svc:ingest', '(コンテナ無し) → (コンテナ無し)（変化なし）')
        sec = self.section()
        self.assertIn('★書きかけ', sec)
        self.assertIn('INGEST_IMAGE_TAG=local-ae8530c0', sec)

    def test_unchanged_container_does_not_count_as_a_swap(self):
        # 11-18 の #1988 の形: build を run で包んだ行は「変化なし」で、→ 後は古いタグのまま。
        self.start_log()
        self.env_tag(60, 'API', 'local-baed88f5', 'local-030dde98')
        self.svc(50, 'api', 'server-api', 'local-baed88f5', 'local-baed88f5')
        self.assertIn('★書きかけ', self.section())

    def test_rewrites_while_waiting_are_measured_from_the_first(self):
        # 11-18 の #1988: 12:54 に書き換え、13:02 に書き直し、13:12 に入れ替え。実際の待ちは 18 分。
        self.start_log()
        self.env_tag(120, 'API', 'local-baed88f5', 'local-075daaaf', by='#1988')
        self.env_tag(112, 'API', 'local-075daaaf', 'local-030dde98', by='#1988')
        self.svc(102, 'api', 'server-api', 'local-baed88f5', 'local-030dde98', by='#1988')
        sec = self.section()
        self.assertIn('遅れて入れ替え（18 分後', sec)
        self.assertIn('API_IMAGE_TAG=local-030dde98', sec)
        self.assertIn('※最初の書き換えは ', sec)
        self.assertNotIn('local-075daaaf', sec)        # 置き換えられた分は別に数えない

    def test_swap_seen_only_in_a_later_before_is_reported_as_unrecorded(self):
        # 11-17 の #1972 の形: 入れ替えは svc:ingest の名前で記録され、実際に動き出したことは
        # 次の作業（#1976）の svc:ingestion の「前」にしか残っていない。
        self.start_log()
        self.env_tag(200, 'INGEST', 'local-ae8530c0', 'local-617bc3e0', by='#1972')
        self.put(194, '#1972', 'svc:ingest', '(コンテナ無し) → (コンテナ無し)（変化なし）')
        self.env_tag(100, 'INGEST', 'local-617bc3e0', 'local-ee55ba9c', by='#1976')
        started = self.ago(194)
        self.svc(96, 'ingestion', 'server-ingest', 'local-617bc3e0', 'local-ee55ba9c', by='#1976',
                 start_old=started)
        sec = self.section()
        self.assertIn('入れ替えの記録が無い', sec)
        self.assertIn('INGEST_IMAGE_TAG=local-617bc3e0', sec)
        self.assertIn('起動 ' + started, sec)
        self.assertNotIn('★', sec)
        self.assertNotIn('遅れて入れ替え', sec)       # ee55ba9c は書き換えの 4 分後に入れ替わった

    def test_deleting_the_key_cancels_the_wait(self):
        # 鍵を消すと compose は素の IMAGE_TAG に戻る。消したタグを待ち続けない。
        self.start_log()
        self.env_tag(60, 'API', 'local-a', 'local-b')
        self.put(55, 's', 'env:API_IMAGE_TAG', 'local-b → (削除)')
        self.svc(54, 'api', 'server-api', 'local-a', '1.0.0')
        self.assertIn('食い違いなし', self.section())

    def test_unrecorded_swap_then_unchanged_wrap_is_not_a_recorded_delay(self):
        # 記録の無い入れ替え（書き換えの 1 分後に起動）の後に、build を包んだ「変化なし」の行が
        # 20 分後に来る。前も後もこのタグだが、入れ替えたのはこの行ではない。
        self.start_log()
        self.env_tag(30, 'API', 'local-a', 'local-b')
        started = self.ago(29)
        self.svc(10, 'api', 'server-api', 'local-b', 'local-b', start_old=started)
        sec = self.section()
        self.assertIn('入れ替えの記録が無い', sec)
        self.assertIn('起動 ' + started, sec)
        self.assertNotIn('遅れて入れ替え', sec)

    def test_updater_hand_written_line_counts(self):
        # 11-18 04:58 の updater の行は `:<タグ>` の直後が空白（@ が無い）。
        self.start_log()
        self.env_tag(30, 'UPDATER', 'local-33f20fca', 'local-185e2bcc')
        self.put(29, 's', 'svc:updater',
                 'edr-platform-updater:local-33f20fca → edr-platform-updater:local-185e2bcc rev=（#1982）')
        self.assertIn('食い違いなし', self.section())

    def test_a_longer_tag_with_the_same_prefix_is_not_a_match(self):
        self.start_log()
        self.env_tag(30, 'API', 'local-a', 'local-abc')
        self.svc(29, 'api', 'server-api', 'local-a', 'local-abcd')
        self.assertIn('★書きかけ', self.section())

    def test_bare_image_tag_and_old_rows_are_not_matched(self):
        self.start_log()
        self.put(30, 's', 'env:IMAGE_TAG', 'x → y')        # 素の IMAGE_TAG は対象外
        with open(self.log, 'a', encoding='utf-8', newline='\n') as f:
            f.write('2001-01-01T00:00:00Z\tby=o\tvia=ssm\ttarget=env:API_IMAGE_TAG\tchange=a → b\n')
        self.assertIn('食い違いなし', self.section())

    def test_read_warns_when_window_predates_log(self):
        with open(self.log, 'w') as f:
            f.write('2099-01-01T00:00:00Z\tby=t\tvia=test\ttarget=log:x\tchange=記録を開始\n')
        out = self.run_tool('read', '--hours', '24').stdout
        self.assertIn('記録開始より前', out)
        self.assertIn('不明', out)

    def test_read_without_log_says_not_recorded(self):
        out = self.run_tool('read').stdout
        self.assertIn('変更が無かったのではなく、記録していません', out)

    def test_read_window_and_traces(self):
        self.start_log()
        with open(self.log, 'a') as f:
            f.write('2001-01-01T00:00:00Z\tby=old\tvia=test\ttarget=x\tchange=古い\n')
        self.run_tool('add', '--by', 'new', '--target', 'y', '--change', '新しい')
        with open(os.path.join(self.repo, '.env'), 'w') as f:
            f.write('A=1\n')
        out = self.run_tool('read', '--hours', '1').stdout
        self.assertIn('by=new', out)
        self.assertNotIn('by=old', out)
        self.assertNotIn('記録開始より前', out)
        self.assertIn('/.env', out)                 # 書き換わったファイルが痕跡に出る
        self.assertIn('2099-01-01T00:00:00Z kizashi-api img:old', out)  # 起動したコンテナも

    def test_read_puts_summaries_first_and_ends_with_a_terminal_line(self):
        # SSM は標準出力を先頭 24,000 バイトで切る。以前は記録の本体を先に出していたので、
        # 変更の多い窓では本体の途中で切れ、後ろの「突き合わせ」と「痕跡」がまるごと
        # 消えた（2026-11-18 実測、read 30）。長さの決まらない本体を最後に回し、
        # 最後の行で「ここまで読めた」を言う。
        self.start_log()
        self.run_tool('add', '--by', 'new', '--target', 'y', '--change', '新しい')
        out = self.run_tool('read', '--hours', '1').stdout
        heads = ['この窓の記録: 1 行', '== 記録どうしの突き合わせ', '== 同じ窓の痕跡',
                 '== 記録の本体（1 行）', 'by=new']
        pos = [out.find(h) for h in heads]
        self.assertNotIn(-1, pos, out)
        self.assertEqual(pos, sorted(pos), out)
        self.assertEqual(out.rstrip('\n').splitlines()[-1], '== 終わり（記録 1 行）')

    def test_read_terminal_line_is_there_even_without_a_log(self):
        out = self.run_tool('read').stdout
        self.assertTrue(out.rstrip('\n').splitlines()[-1].startswith('== 終わり'), out)

    # ---- docker ps を起動しない（検証 EC2 の自分の EDR を鳴らさない）----
    # 2026-12-15 15:58:21Z、`docker ps -a --format {{.Names}}` 由来の
    # 「Container and Orchestration Discovery」を実測。一覧は Engine API から読む。

    def test_run_reads_the_service_from_the_engine_api_not_docker_ps(self):
        self.start_log()
        self.run_tool('run', '--by', 's', '--service', 'api', '--',
                      'bash', '-c', f'echo img:new > {self.state}')
        self.assertEqual([c for c in self.calls(self.docker_calls) if c.split()[:1] == ['ps']], [])
        # 前と後の 2 回。docker ps -a --filter label=… と同じ問い（all=1 と label）
        api = self.calls(self.api_calls)
        self.assertEqual(len(api), 2, api)
        for path in api:
            u = urllib.parse.urlparse(path)
            q = urllib.parse.parse_qs(u.query)
            self.assertEqual(u.path, '/containers/json')
            self.assertEqual(q.get('all'), ['1'])
            self.assertEqual(json.loads(q['filters'][0]), {'label': ['com.docker.compose.service=api']})
        # inspect には docker ps の {{.ID}} と同じ 12 桁を渡す
        insp = [c.split()[-1] for c in self.calls(self.docker_calls) if c.startswith('inspect')]
        self.assertEqual(insp, ['c10000000000', 'c10000000000'])

    def test_service_without_a_container_is_still_no_container(self):
        self.start_log()
        self.run_tool('run', '--by', 's', '--service', 'nosuch', '--', 'true')
        self.assertIn('change=(コンテナ無し) → (コンテナ無し)（変化なし）', self.lines()[-1])

    def test_unreadable_engine_api_is_not_written_as_no_container(self):
        self.start_log()
        self.env['DOCKER_HOST'] = 'unix://' + os.path.join(self.tmp.name, 'none.sock')
        self.run_tool('run', '--by', 's', '--service', 'api', '--', 'true')
        last = self.lines()[-1]
        self.assertIn('(コンテナの一覧を読めません)', last)
        self.assertNotIn('(コンテナ無し)', last)

    def test_read_traces_name_containers_like_docker_ps(self):
        self.start_log()
        out = self.run_tool('read', '--hours', '1').stdout
        self.assertEqual([c for c in self.calls(self.docker_calls) if c.split()[:1] == ['ps']], [])
        # 先頭の / を落とし、--link の別名は飛ばし、別名しか無ければ , で繋ぐ（docker ps と同じ）。
        # コンテナの数によらず inspect は 1 回で、全部の名前をまとめて渡す（下の「起動回数」）。
        insp = [c.split()[-2:] for c in self.calls(self.docker_calls)
                if c.startswith('inspect') and 'StartedAt}} {{.Name}}' in c]
        self.assertEqual(insp, [['kizashi-api', 'x/only,y/only']])
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.calls(self.api_calls)[-1]).query)
        self.assertEqual(q.get('all'), ['1'])
        self.assertNotIn('filters', q)
        self.assertIn('2099-01-01T00:00:00Z kizashi-api img:old', out)

    def test_read_traces_say_unknown_when_the_engine_api_is_unreadable(self):
        self.start_log()
        self.env['DOCKER_HOST'] = 'tcp://127.0.0.1:1'
        out = self.run_tool('read', '--hours', '1').stdout
        self.assertIn('★コンテナの一覧を読めません', out)
        self.assertIn('不明', out)
        self.assertEqual(out.rstrip('\n').splitlines()[-1], '== 終わり（記録 0 行）')


    # ---- 起動回数（検証 EC2 の自分の EDR の「短時間の大量プロセス生成」を鳴らさない）----
    #
    # 2026-12-16 07:16:26Z、`edr-change add` と `verify-marker.sh release` を打っただけの
    # 1 秒に bash 32・awk 20・cat 10 … が立ち、振る舞いルール「[BEHAVIORAL] 短時間の大量
    # プロセス生成（100 件 / 5 秒）」が鳴った。主因は via() で、親を 1 段たどるたびに
    # awk と cat を起動していた。env は鍵の数だけ emit するので、それが鍵の数だけ増える。
    #
    # 外部コマンドに代役を置いて起動を数える（前例: scripts/tests/ec2-image-prune.sh の 9 節）。
    # 代役は呼ばれたら名前を控えて本物に渡すので、結果は変わらない。

    COUNTED = ('awk', 'cat', 'date', 'sed', 'head', 'tail', 'cut', 'tr', 'basename',
               'sort', 'wc', 'grep', 'find', 'mktemp', 'rm')

    def counting_path(self):
        d = os.path.join(self.tmp.name, 'count-bin')
        self.launches = os.path.join(self.tmp.name, 'launches')
        if not os.path.isdir(d):
            os.makedirs(d)
            for name in self.COUNTED:
                real = shutil.which(name, path=self.env['PATH'])
                if not real:
                    continue
                with open(os.path.join(d, name), 'w', newline='\n') as f:
                    f.write(f'#!/bin/sh\necho {name} >>"$LAUNCHES"\nexec {real} "$@"\n')
                os.chmod(os.path.join(d, name), 0o755)
        self.env['PATH'] = d + os.pathsep + self.env['PATH']
        self.env['LAUNCHES'] = self.launches

    def launched(self):
        got = self.calls(self.launches)
        if os.path.exists(self.launches):
            os.remove(self.launches)
        return got

    def nested(self, depth, *args):
        # 親を depth 段積んでから道具を起こす（SSM の sudo → bash → … の連なりの代わり）。
        # `; exit $?` を付けるのは、bash -c が単一のコマンドを exec で置き換えて
        # 段が積まれないのを防ぐため。
        cmd = [BASH, TOOL, *args]
        for _ in range(depth):
            cmd = [BASH, '-c', '"$@"; exit $?', '_', *cmd]
        return subprocess.run(cmd, env=self.env, capture_output=True, text=True)

    def test_add_launches_no_external_command_whatever_the_parent_depth(self):
        # via() を実際に辿らせる（EDR_CHANGE_VIA を外す）。旧実装は 1 段ごとに awk と cat。
        self.start_log()
        self.env.pop('EDR_CHANGE_VIA')
        self.counting_path()
        for depth in (1, 8):
            p = self.nested(depth, 'add', '--by', 's', '--target', 'x', '--change', 'a → b',
                            '--undo', 'u', '--why', 'w')
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(self.launched(), [], f'親 {depth} 段で外部コマンドを起動しています')
        last = self.lines()[-1].split('\t')
        self.assertRegex(last[0], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')
        self.assertEqual(last[2], 'via=local')           # 辿った結果は前と同じ
        self.assertEqual(last[3:], ['target=x', 'change=a → b', 'undo=u', 'why=w'])

    def test_add_time_is_utc_whatever_the_local_zone(self):
        # date -u をやめて組み込みで時刻を書くので、TZ に引きずられないことを留める。
        self.start_log()
        self.env['TZ'] = 'JST-9'
        before = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        self.run_tool('add', '--by', 's', '--target', 'x', '--change', 'a')
        after = datetime.datetime.now(datetime.timezone.utc)
        ts = datetime.datetime.strptime(self.lines()[-1].split('\t')[0], '%Y-%m-%dT%H:%M:%SZ')
        ts = ts.replace(tzinfo=datetime.timezone.utc)
        self.assertTrue(before <= ts <= after, (before, ts, after))

    def test_via_is_still_found_through_the_parents(self):
        # 組み込みの read で辿っても、親の comm で ssm / ssh を見分けること。
        self.start_log()
        self.env.pop('EDR_CHANGE_VIA')
        fake = os.path.join(self.tmp.name, 'sshd-x')
        os.symlink(BASH, fake)      # comm が sshd-x になる親
        p = subprocess.run([fake, '-c', '"$@"; exit $?', '_', BASH, TOOL, 'add', '--by', 's',
                            '--target', 'x', '--change', 'a'],
                           env=self.env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.lines()[-1].split('\t')[2], 'via=ssh')

    def env_files(self, n):
        old = ''.join(f'K{i}=old{i}\n' for i in range(n)) + 'JWT_SECRET=aaaaaaaa\n'
        new = ''.join(f'K{i}=new{i}\n' for i in range(n)) + 'JWT_SECRET=bbbbbbbb\n'
        with open(os.path.join(self.repo, f'.env.bak-{n}'), 'w') as f:
            f.write(old)
        with open(os.path.join(self.repo, '.env'), 'w') as f:
            f.write(new)

    def test_env_launches_the_same_count_for_3_and_40_keys(self):
        self.start_log()
        self.env.pop('EDR_CHANGE_VIA')
        self.counting_path()
        got = {}
        for n in (3, 40):
            self.env_files(n)
            p = self.nested(4, 'env', '--by', 's', '--from', f'.env.bak-{n}')
            self.assertEqual(p.returncode, 0, p.stderr)
            got[n] = sorted(self.launched())
        self.assertEqual(got[3], got[40], '鍵の数に比例して起動しています')
        self.assertLessEqual(len(got[40]), 5, got[40])
        body = '\n'.join(self.lines())
        self.assertIn('target=env:K39\tchange=old39 → new39\tundo=K39=old39 に戻す（控え .env.bak-40）', body)
        self.assertIn('target=env:JWT_SECRET\tchange=***(8文字) → ***(8文字)（値は変更、伏せ字）'
                      '\tundo=JWT_SECRET を .env.bak-40 の値に戻す', body)

    def test_read_launches_the_same_count_for_1_and_12_files(self):
        self.start_log()
        self.counting_path()
        got = {}
        for n in (1, 12):
            for i in range(n):
                with open(os.path.join(self.dl, f'f{i}'), 'w') as f:
                    f.write('x')
            out = self.run_tool('read', '--hours', '1').stdout
            got[n] = sorted(self.launched())
            self.assertRegex(out, r'\n\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ ' + re.escape(self.dl) + '/f0\n')
        self.assertEqual(got[1], got[12], '書き換わったファイルの数に比例して起動しています')
        self.assertEqual(got[12].count('date'), 1, got[12])   # 窓の起点を出す 1 回だけ
        # コンテナは 2 つあるが inspect は 1 回
        insp = [c for c in self.calls(self.docker_calls) if c.startswith('inspect')]
        self.assertEqual(len(insp), 2, insp)    # read を 2 回なので 2


WRAPPER = os.path.join(ROOT, 'scripts', 'ec2-change-log.sh')

# SSM の代役。送られる本文を控え、ssm-run.sh と同じく UTF-8 でなければ断り、
# 通れば手元の bash でそのまま流す（端末側の振る舞いまで見るため）。
FAKE_SSM = textwrap.dedent('''\
    #!/usr/bin/env bash
    cp "$2" "$CAPTURE"
    python3 -c 'import sys; open(sys.argv[1], "rb").read().decode("utf-8")' "$2" \\
      || { echo "スクリプトが UTF-8 ではありません: $2" >&2; exit 1; }
    bash "$2"
''')


class Ec2ChangeLogWrapper(unittest.TestCase):
    """scripts/ec2-change-log.sh（手元から SSM で送る口）の約束。

    - install は origin/main と違う本体を送らない（2026-11-09、古いツリーから
      送って検証 EC2 の本体を #1783 より前の版へ巻き戻した）
    - 入れ替えたら記録に 1 行残る（以前は install の入れ替えが記録に残らなかった）
    - 日本語の引数が C ロケールでも UTF-8 の本文で届く（printf %q が壊していた）
    """

    def git(self, cwd, *args):
        subprocess.run(['git', '-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false',
                        '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
                        '-c', 'init.defaultBranch=main', *args],
                       cwd=cwd, check=True, capture_output=True)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name.replace('\\', '/')
        self.d = d
        self.origin = f'{d}/origin.git'
        self.repo = f'{d}/repo'
        self.git(d, 'init', '-q', '--bare', self.origin)
        self.git(d, 'init', '-q', self.repo)
        for rel, srcp in (('scripts/ec2-change-log.sh', WRAPPER),
                          ('deploy/scripts/edr-change.sh', TOOL)):
            os.makedirs(os.path.dirname(f'{self.repo}/{rel}'), exist_ok=True)
            shutil.copyfile(srcp, f'{self.repo}/{rel}')
        self.commit(self.repo, 'base')
        self.git(self.repo, 'remote', 'add', 'origin', self.origin)
        self.git(self.repo, 'push', '-q', 'origin', 'HEAD:main')
        self.git(self.repo, 'fetch', '-q', 'origin')

        self.bin = f'{d}/edr-change'           # 検証 EC2 の /usr/local/bin/edr-change の代わり
        self.log = f'{d}/changes.log'
        self.capture = f'{d}/sent.sh'
        runner = f'{d}/fake-ssm.sh'
        with open(runner, 'w', newline='\n') as f:
            f.write(FAKE_SSM)
        with open(self.log, 'w', encoding='utf-8', newline='\n') as f:
            f.write('2000-01-01T00:00:00Z\tby=t\tvia=test\ttarget=log:x\tchange=記録を開始\n')
        # LC_ALL=C: Windows の Git Bash で LANG が無いときと同じ状態。
        self.env = dict(os.environ, EDR_SSM_RUN=runner, CAPTURE=self.capture,
                        EDR_CHANGE_BIN=self.bin, EDR_CHANGE_SUDO='', EDR_CHANGE_LOG=self.log,
                        LC_ALL='C', LANG='C')
        self.env.pop('SSH_CLIENT', None)

    def tearDown(self):
        self.tmp.cleanup()

    def commit(self, cwd, msg):
        self.git(cwd, 'add', '-A')
        self.git(cwd, 'commit', '-q', '-m', msg)

    def wrapper(self, *args):
        return subprocess.run([BASH, f'{self.repo}/scripts/ec2-change-log.sh', *args],
                              env=self.env, capture_output=True, text=True, encoding='utf-8',
                              # SSM はバイトで切るので、文字の途中で切れた出力も読めるように。
                              errors='replace')

    def lines(self):
        with open(self.log, encoding='utf-8') as f:
            return f.read().splitlines()

    @staticmethod
    def sha(path):
        with open(path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()

    def put_old_binary(self):
        with open(self.bin, 'w', newline='\n') as f:
            f.write('#!/bin/sh\necho old\n')
        return self.sha(self.bin)

    def test_install_from_main_replaces_and_records_one_line(self):
        old = self.put_old_binary()
        p = self.wrapper('install', '--by', 'セッションA')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        new = self.sha(f'{self.repo}/deploy/scripts/edr-change.sh')
        self.assertEqual(self.sha(self.bin), new)
        self.assertIn(f'{old} → {new}', p.stdout)
        self.assertEqual(self.sha(self.bin + '.prev'), old)       # 戻せる
        last = self.lines()[-1].split('\t')
        self.assertEqual(last[1], 'by=セッションA')
        self.assertEqual(last[3], f'target=file:{self.bin}')
        self.assertEqual(last[4], f'change=sha256 {old} → {new}')
        self.assertIn(f'undo=sudo install -m 0755 -o root -g root {self.bin}.prev {self.bin}', last)

    def test_reinstalling_the_same_version_writes_nothing(self):
        shutil.copyfile(f'{self.repo}/deploy/scripts/edr-change.sh', self.bin)
        os.chmod(self.bin, 0o755)
        p = self.wrapper('install', '--by', 's')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('入れ替えません', p.stdout)
        self.assertEqual(len(self.lines()), 1)

    def test_install_from_a_stale_tree_is_refused(self):
        # 2026-11-09 の形: 手元のツリーは古く、origin/main は先へ進んでいる。
        other = f'{self.d}/other'
        self.git(self.d, 'clone', '-q', self.origin, other)
        with open(f'{other}/deploy/scripts/edr-change.sh', 'a', newline='\n') as f:
            f.write('# main で直した\n')
        self.commit(other, 'fix on main')
        self.git(other, 'push', '-q', 'origin', 'HEAD:main')
        old = self.put_old_binary()
        p = self.wrapper('install', '--by', 's')
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
        self.assertIn('origin/main', p.stderr)
        self.assertFalse(os.path.exists(self.capture), '止めたのに SSM へ送っている')
        self.assertEqual(self.sha(self.bin), old)
        self.assertEqual(len(self.lines()), 1)

    def test_stale_origin_main_in_a_branch_limited_checkout_is_refreshed(self):
        # remote.origin.fetch が main を写さない（枝限定の clone など）と、
        # `git fetch origin main` は origin/main を更新しない。古い origin/main と
        # 比べて通してはいけない。
        other = f'{self.d}/other'
        self.git(self.d, 'clone', '-q', self.origin, other)
        with open(f'{other}/deploy/scripts/edr-change.sh', 'a', newline='\n') as f:
            f.write('# main で直した\n')
        self.commit(other, 'fix on main')
        self.git(other, 'push', '-q', 'origin', 'HEAD:main')
        self.git(self.repo, 'config', 'remote.origin.fetch',
                 '+refs/heads/feature:refs/remotes/origin/feature')
        old = self.put_old_binary()
        p = self.wrapper('install', '--by', 's')
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
        self.assertFalse(os.path.exists(self.capture), '古い origin/main と比べて送っている')
        self.assertEqual(self.sha(self.bin), old)

    def test_allow_non_main_sends_and_says_so_in_the_record(self):
        with open(f'{self.repo}/deploy/scripts/edr-change.sh', 'a', newline='\n') as f:
            f.write('# 手元だけの変更\n')
        self.put_old_binary()
        p = self.wrapper('install', '--by', 's', '--allow-non-main')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.sha(self.bin), self.sha(f'{self.repo}/deploy/scripts/edr-change.sh'))
        self.assertIn('--allow-non-main', self.lines()[-1])

    def test_fetch_failure_stops_install(self):
        self.git(self.repo, 'remote', 'set-url', 'origin', f'{self.d}/no-such-remote.git')
        old = self.put_old_binary()
        p = self.wrapper('install', '--by', 's')
        self.assertEqual(p.returncode, 4, p.stdout + p.stderr)
        self.assertIn('fetch', p.stderr)
        self.assertFalse(os.path.exists(self.capture))
        self.assertEqual(self.sha(self.bin), old)

    def test_japanese_arguments_survive_a_c_locale(self):
        # Windows の Git Bash（LANG 無し）で printf %q が日本語を壊し、
        # ssm-run.sh の UTF-8 検査で弾かれていた（2026-11-09 実測）。
        bindir = f'{self.d}/bin'
        os.makedirs(bindir)
        shutil.copyfile(TOOL, f'{bindir}/edr-change')
        os.chmod(f'{bindir}/edr-change', 0o755)
        self.env['PATH'] = bindir + os.pathsep + self.env['PATH']
        change = "前 → 後 '\"$x `y` \\z"
        p = self.wrapper('add', '--by', '日本語の名前', '--target', 'sg:sg-1:22',
                         '--change', change, '--why', '理由')
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        with open(self.capture, 'rb') as f:
            f.read().decode('utf-8')
        last = self.lines()[-1].split('\t')
        self.assertEqual(last[1], 'by=日本語の名前')
        self.assertEqual(last[4], f'change={change}')
        self.assertEqual(last[5:], ['why=理由'])

    # ---- read: 読み切れたかを終端の行で確かめる ----
    #
    # SSM は標準出力を先頭 24,000 バイトで切り、末尾に `--output truncated--` を
    # 付けるだけで Success/0 を返す。2026-11-18、read 30 がこれで切れ、後ろの CloudTrail
    # の欄が普通に出たので全部読めたように見えた。

    def read_via(self, runner_body):
        bindir = f'{self.d}/bin'
        os.makedirs(bindir)
        shutil.copyfile(TOOL, f'{bindir}/edr-change')
        os.chmod(f'{bindir}/edr-change', 0o755)
        # read は CloudTrail も引くので aws が要る。何も返さない代役。
        with open(f'{bindir}/aws', 'w', newline='\n') as f:
            f.write('#!/usr/bin/env bash\nexit 0\n')
        os.chmod(f'{bindir}/aws', 0o755)
        runner = f'{self.d}/fake-ssm.sh'
        with open(runner, 'w', newline='\n') as f:
            f.write(runner_body)
        for k in ('EDR_CHANGE_REPO', 'EDR_CHANGE_DOWNLOADS'):
            os.makedirs(f'{self.d}/{k}', exist_ok=True)
            self.env[k] = f'{self.d}/{k}'
        self.env['PATH'] = bindir + os.pathsep + self.env['PATH']
        return self.wrapper('read', '24')

    def test_read_that_ssm_truncated_says_so_and_fails(self):
        p = self.read_via('#!/usr/bin/env bash\nbash "$2" | head -c 120\n'
                          'printf -- "--output truncated--\\n"\n')
        self.assertEqual(p.returncode, 6, p.stdout + p.stderr)
        self.assertIn('最後まで読めていません', p.stdout)
        self.assertIn('24,000 バイト', p.stdout)
        # 目に入る最後の所に出す（CloudTrail の欄より後ろ）。
        self.assertGreater(p.stdout.rfind('最後まで読めていません'), p.stdout.find('== AWS 側の変更'))

    def test_read_without_the_terminal_line_fails(self):
        # 切れ目の目印が無くても（途中で止まった・古い edr-change）、終端の行が無ければ断る。
        p = self.read_via('#!/usr/bin/env bash\nbash "$2" | grep -v "^== 終わり"\n')
        self.assertEqual(p.returncode, 6, p.stdout + p.stderr)
        self.assertIn('終端の行（== 終わり）がありません', p.stdout)

    def test_read_that_arrived_whole_is_quiet(self):
        tmpdir = f'{self.d}/tmpdir'
        os.makedirs(tmpdir)
        self.env['TMPDIR'] = tmpdir
        p = self.read_via(FAKE_SSM)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('== 終わり', p.stdout)
        self.assertNotIn('読めていません', p.stdout + p.stderr)
        # 受け取った本文の控えは消える（PR #1998 のレビュー: 控えの変数を CloudTrail の
        # 欄が上書きし、EXIT の trap が別のものを消そうとして控えが残っていた）。
        self.assertEqual(os.listdir(tmpdir), [])


SSM_RUN = os.path.join(ROOT, 'deploy', 'scripts', 'ssm-run.sh')

# aws の代役。get-command-invocation の --query に応じて、控えた本文を返す。
FAKE_AWS = textwrap.dedent('''\
    #!/usr/bin/env bash
    case "$*" in
      *send-command*) echo cmd-1 ;;
      *"--query Status"*) echo Success ;;
      *StandardOutputContent*) cat "$FAKE_OUT" ;;
      *StandardErrorContent*) echo ;;
      *ResponseCode*) echo 0 ;;
    esac
''')


class SsmRunTruncation(unittest.TestCase):
    """deploy/scripts/ssm-run.sh は、SSM が出力を切ったら黙らない。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        bindir = os.path.join(d, 'bin')
        os.makedirs(bindir)
        with open(os.path.join(bindir, 'aws'), 'w', newline='\n') as f:
            f.write(FAKE_AWS)
        os.chmod(os.path.join(bindir, 'aws'), 0o755)
        self.out = os.path.join(d, 'out')
        self.script = os.path.join(d, 's.sh')
        with open(self.script, 'w', newline='\n') as f:
            f.write('echo hi\n')
        self.env = dict(os.environ, PATH=bindir + os.pathsep + os.environ['PATH'],
                        HOME=d, FAKE_OUT=self.out)

    def tearDown(self):
        self.tmp.cleanup()

    def run_with(self, content):
        with open(self.out, 'w', encoding='utf-8', newline='\n') as f:
            f.write(content)
        return subprocess.run([BASH, SSM_RUN, 'i-0', self.script, '30'], env=self.env,
                              capture_output=True, text=True, encoding='utf-8')

    def test_truncated_output_warns_but_keeps_the_exit_code(self):
        # 実物の形: 行の途中で切れ、その直後に目印が付く（2026-11-18 実測）。
        p = self.run_with('記録の行 docker c--output truncated--\n')
        self.assertEqual(p.returncode, 0, p.stderr)   # CI の配備を長いログだけで赤にしない
        self.assertIn('::warning::SSM の標準出力が途中で切れています', p.stderr)
        self.assertIn('--output truncated--', p.stdout)

    def test_the_marker_in_the_middle_is_not_a_truncation(self):
        p = self.run_with('文書に --output truncated-- と書いてある\n== 終わり\n')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertNotIn('途中で切れています', p.stderr)

if __name__ == '__main__':
    if not sys.platform.startswith('linux'):
        # 検証 EC2（Ubuntu）の道具なので Linux でしか意味を持たない。飛ばして 0 を
        # 返すと「緑」に見えるので、走らせていないことを終了コード 2 で言う。
        print('edr_change_test: Linux 専用です（ここは %s）。走らせていません。' % sys.platform)
        sys.exit(2)
    unittest.main()
