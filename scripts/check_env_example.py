#!/usr/bin/env python3
"""docker-compose.yml が参照する env が .env.example に書かれていること。

**「設定したのに効かない」の裏返しです。**
[[issue_compose_never_passed_the_env]] は「.env に書いたのに compose が
渡していない」18 件でした。こちらは **compose が渡す用意をしているのに、
書く場所が示されていない** 側です。

実測 (2026-09-24): compose が参照する 123 件のうち 28 件が .env.example に
無く、そのうち **9 件は既定値も持っていませんでした**。既定値がある
（`${X:-9093}` のような）ものは未設定でも動きますが、既定値が無いものは
**未設定だとその機能が黙って死にます。**

代表例が `ALERT_WATCHDOG_URL` でした。未設定だとデッドマンスイッチが
armed にならず、**Alertmanager ごと死んだことに誰も気づけません。**
他のアラートは Slack に届くので外形は正常に見えます。存在を知る手段が
起動時の stderr 1 行だけ、という状態でした。

## 既定値があるものは落としません

`${GRAFANA_PORT:-3001}` のように既定値を持つものは、未設定でも意図した
値で動きます。ここまで要求すると**書くこと自体が目的になり、表が
形骸化します**（この repo が繰り返し避けてきた形）。落とすのは
「未設定だと壊れる」ものだけに絞ります。
"""
from __future__ import annotations

import bisect
import os
import re
import sys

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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPOSE = os.path.join(ROOT, 'docker-compose.yml')
EXAMPLE = os.path.join(ROOT, '.env.example')

# ★**走査範囲がゲートです。** この検査は 2026-11-11 まで
# `docker-compose.yml` **1 本だけ**を見ていました（repo には 10 本ある）。
# そのため `deploy/backup/docker-compose.backup.yml` が要求する
# `S3_BUCKET` / `GCS_BUCKET` / `AWS_DEFAULT_REGION` が .env.example に
# 1 件も無いまま通っていました。**退避先を決める変数**です
# （[[issue_backup_never_succeeded_dsn]] と同じ箱の話）。
_WALK_SKIP = {'.git', '.claude', 'node_modules', '.next', 'vendor', 'dist'}
# 公開版の雛形は別管理（overlay は未コンパイルで、実体とは別物）
_PATH_SKIP = ('scripts/public-snapshot/',)

# 走査が壊れていないことの下限。**上限ではありません。**
COMPOSE_FILE_FLOOR = 8       # 実測 2026-11-11: 10 本
TOUCHED_FLOOR = 150          # 実測 2026-11-11: 202 件（宛先キーを数えるのを
                             # やめて 272 → 202。数え方は compose_touches 参照）


def compose_files() -> dict[str, str]:
    """repo 内の compose ファイルを全部返します（相対パス → 本文）。

    `git ls-files` を使いません。**CI でも手元でも、worktree でも同じ結果に
    なるもの**で数えます。
    """
    out: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in _WALK_SKIP]
        for fn in filenames:
            if not (fn.startswith('docker-compose') and fn.endswith(('.yml', '.yaml'))):
                continue
            rel = os.path.relpath(os.path.join(dirpath, fn), ROOT).replace(os.sep, '/')
            if rel.startswith(_PATH_SKIP):
                continue
            with open(os.path.join(dirpath, fn), encoding='utf-8') as fh:
                out[rel] = fh.read()
    return out


def _appears_in_repo(name: str) -> bool:
    """`name` が .env.example 以外のどこかに現れるか。

    `UNUSED_OK` の逃げ道を使えるのは「compose 以外の経路が実在する」もの
    だけです。**現れない名前を例外にできると、逃げ道そのものが穴になります。**
    """
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in _WALK_SKIP]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, ROOT).replace(os.sep, '/')
            if rel == '.env.example':
                continue
            try:
                with open(full, encoding='utf-8', errors='ignore') as fh:
                    if name in fh.read():
                        return True
            except OSError:
                continue
    return False


# `- VAR` だけの行は **ホストの env をそのまま素通しする**書き方です。
# `${VAR}` でも `VAR: 値` でもないので、素の正規表現では見えません。
# 実測 (2026-11-11): これを見落として `GOOGLE_APPLICATION_CREDENTIALS` を
# 「どの compose も渡していない」と誤判定しました（backup compose が
# この形で渡しています）。
_PASS = re.compile(r'^[ \t]*-[ \t]*([A-Z][A-Z0-9_]*)[ \t]*$', re.M)
# ★**宛先のキー名は数えません**（`VAR: 値` の左側）。これは
# **コンテナ側の env 名**であって、`.env` の同名の行とは無関係です。
#
# 実測 (2026-11-11、Codex の指摘 P2 で判明): 最初の実装はこれを数えており、
# **5 件を「渡している」と誤って緑にしていました。**
#
#     PGPASSWORD: ${POSTGRES_PASSWORD:-edr_dev_password}   別名から来る
#     BACKUP_DIR: /var/backups/db                          固定値
#     CERT_DIR: /certs / AGENT_BIN_DIR: /downloads          固定値
#     NATS_URL: nats://nats-1:4222,...                      固定値
#
# **固定値はむしろ「`.env` の値が無視される」証拠です。** 数えるのは
# 「`.env` の値がコンテナへ届く」2 つの形だけ —— 補間と素通し。
#
# `$$VAR` は compose のエスケープで、**コンテナのシェルが読む**（`.env` の
# 補間ではない）。先読みで除きます。実測では `$$` だけで出る名前は 0 件
# でしたが、数え方の意味が違うので分けておきます。
_NAME_ONLY = re.compile(r'(?<!\$)\$\{?([A-Z][A-Z0-9_]*)')


def compose_touches(files: dict[str, str]) -> set[str]:
    """どれか 1 本の compose が触っている名前をすべて返します。

    数えるのは **`.env` の値がコンテナへ届く形だけ**です。

        ${VAR} / ${VAR:-既定} / $VAR   補間（_REF と _NAME_ONLY）
        - VAR                           素通し（_PASS）

    **`VAR: 値` の左側（宛先キー）は数えません。** コンテナ側の env 名で
    あって、`.env` の同名の行とは無関係だからです —— 固定値ならむしろ
    `.env` の値が無視される証拠です（Codex の指摘 P2、2026-11-11）。

    実測でこの数え方を 3 回間違えました:

        落とした／数えすぎた形        誤判定した欄
        - VAR の素通しを落とす        GOOGLE_APPLICATION_CREDENTIALS
        ${A:-${B}} の内側を落とす     IMAGE_TAG
        宛先キーを数える              PGPASSWORD ほか 5 件（緑にしていた）
    """
    out: set[str] = set()
    for text in files.values():
        out |= {m.group(1) for m in _REF.finditer(text)}
        # ★`${A:-${B}}` の入れ子は `_REF` では内側が見えません（既定値が
        # `[^}]*` なので最初の `}` で止まり、`B` は既定値の一部に
        # なります）。実測 (2026-11-11): `IMAGE_TAG` を「渡していない」と
        # 誤判定しました —— `${API_IMAGE_TAG:-${IMAGE_TAG}}` の内側です。
        out |= set(_NAME_ONLY.findall(text))
        out |= set(_PASS.findall(text))
    return out

# Go が読む形。`os.Getenv("X")` / `os.LookupEnv("X")`。
_GETENV = re.compile(r'os\.(?:Getenv|LookupEnv)\(\s*"([A-Z][A-Z0-9_]*)"')
# シェル・ansible テンプレートが読む形。
_SHELL_REF = re.compile(r'(?<!\$)\$\{?([A-Z][A-Z0-9_]*)')

# `.env` の値を読みうる場所。**`.github/` は入れない** —— GitHub Actions の
# `secrets.X` は別の名前空間で、`.env` とは何の関係もない（実測: `AZURE_*` の
# 3 件は agent-driver-windows.yml に在るが、サーバは 1 行も読まない）。
_CONSUMER_DIRS = ('server', 'agent', 'scripts', 'deploy')
_CONSUMER_EXT = ('.go', '.sh', '.j2', '.yml', '.yaml', '.py', '.ps1', '.tf', '.bash')


# 囮。**この 3 つは誰も読まないことを実測済み**（2026-11-11 に .env.example
# から外した）。消費者の走査が広がりすぎると、死んだ欄を黙って飲み込む ——
# そのとき、この 3 つが先に捕まる。`.github/` を混ぜると AZURE_CLIENT_SECRET
# が引っかかる（GitHub Actions の secret。別の名前空間）。
_CANARY_DEAD = ('AZURE_CLIENT_SECRET', 'GCP_PROJECT_ID', 'NEXTAUTH_SECRET')


def consumed_in_code() -> set[str]:
    """compose 以外で `.env` の名前を読んでいるもの。

    **compose が宛先キーを固定していても、binary は読む。** 例えば
    `BACKUP_DIR: /var/backups/db` はコンテナ内の固定パスだが、
    `deploy/local/run-native.sh`（docker を使わない起動）では `.env` の
    `./backups` が効く。だから「compose が渡していない」だけでは
    「誰も読まない」とは言えない。

    **落とすのはどちらにも無いものだけ。** 実測 (2026-11-11) でこれに
    当たったのは `AZURE_*` 3 件・`GCP_PROJECT_ID`・`OTEL_SERVICE_NAME`。
    """
    out: set[str] = set()
    for top in _CONSUMER_DIRS:
        base = os.path.join(ROOT, top)
        if not os.path.isdir(base):
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in _WALK_SKIP]
            for fn in filenames:
                if not fn.endswith(_CONSUMER_EXT) or fn.startswith('.env'):
                    continue
                try:
                    with open(os.path.join(dirpath, fn), encoding='utf-8',
                              errors='ignore') as fh:
                        text = fh.read()
                except OSError:
                    continue
                if fn.endswith('.go'):
                    out |= set(_GETENV.findall(text))
                else:
                    out |= set(_SHELL_REF.findall(text))
    return out


# 逆向きの検査の例外。**名前だけでなく理由を書くこと。**
#
# ここに足せるのは「compose 以外の経路が実在する」ものだけです。
# `main()` が、**この表の名前が repo のどこかに現れることを確かめます** ——
# 現れない名前を例外にすると、死んだ欄を永久に隠せてしまいます。
UNUSED_OK: dict[str, str] = {
    # pgconn（pgx）が libpq 互換で環境から読む。**コード上に
    # os.Getenv("PGPASSWORD") は無い**ので、`consumed_in_code()` では
    # 見えない。deploy/.env.prod.example が env_file で 3 サービスへ配る。
    # docker では compose が POSTGRES_PASSWORD から入れるので届かない ——
    # それは .env.example 側に書いた。
    'PGPASSWORD': 'pgconn が libpq 互換で環境から読む（コードに os.Getenv が無い）',
}

# `${VAR}` と `${VAR:-default}` の両方を拾い、既定値の有無を持って返す。
_REF = re.compile(r'\$\{([A-Z][A-Z0-9_]*)(?::-([^}]*))?\}')
# `X=` / `# X=` のどちらも「書かれている」と数える。コメントアウトは
# **値を空にしたいとき**の書き方なので、存在の証拠にはなる。
_DECL = re.compile(r'^([A-Z][A-Z0-9_]*)\s*=', re.M)
# コメントアウトされた設定（`# NAME=` だけの行）も「書かれている」と数える。
# **ただし本文中の言及は数えない。** 実測 (2026-09-24): 私が書いた説明文
# `# EDR_SIGMA_DB_RULES=0 は DB ルールを…` が宣言として数えられ、
# **その変数を .env.example から消しても検査が通りました**（変異で発覚）。
# 行末までが `NAME=値` の形のときだけコメントアウト扱いにする。
_DECL_COMMENTED = re.compile(r'^#\s*([A-Z][A-Z0-9_]*)\s*=[^\s]*$', re.M)

# compose 自身が組み立てるもの。`.env` に書く対象ではない。
# 既定値を持たない参照の下限。**上限ではありません。**
#
# 「既定値があるものは落とさない」という枝が無効化されると、検査は
# どんな抜けにも 0 件を返します。実測 (2026-09-24) で 70 件なので、
# 半分を切ったら分類が壊れていると見なします。
NO_DEFAULT_FLOOR = 35

INTERNAL = {
    'COMPOSE_PROJECT_NAME',  # docker compose の予約名
    'GIT_COMMIT',            # CI/ビルドが渡す
}


def compose_refs(text: str) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for m in _REF.finditer(text):
        # 同じ変数が複数箇所に出るとき、既定値を持つ方を優先して覚える
        name, default = m.group(1), m.group(2)
        if name not in out or (out[name] is None and default is not None):
            out[name] = default
    return out


# **この変数は、このサービスに届いていなければならない。**
#
# .env.example に書かれていても、compose が**違うサービス**に渡していると
# やはり「設定したのに効かない」になります。実測 (2026-09-25):
#
#   UPDATER_DB_POLL_INTERVAL / UPDATER_HEALTH_INTERVAL
#       読むのは cmd/updater だけなのに api に渡していた
#   EDR_SIGMA_DB_RULES
#       api と detection が**対で読む**スイッチなのに detection にだけ渡し、
#       0 にすると **api も detection も DB ルールを評価する**二重評価になった
#
# 全変数の読み手を自動で割り出すのは重いので、読み手が 1 つに決まっていて
# 間違えると害のあるものだけを並べます。
REQUIRED_IN: dict[str, tuple[str, ...]] = {
    'EDR_SIGMA_DB_RULES': ('api', 'detection'),
    'UPDATER_DB_POLL_INTERVAL': ('updater',),
    'UPDATER_HEALTH_INTERVAL': ('updater',),
}

_SERVICE = re.compile(r'^  ([a-z0-9][a-z0-9_-]*):', re.M)


def service_blocks(text: str) -> dict[str, str]:
    """services: 直下の各サービスの本文（次のサービスの見出しまで）。"""
    text = text.replace(chr(13), '')
    start = re.search(r'^services:[ \t]*$', text, re.M)
    if not start:
        return {}
    body = text[start.end():]
    end = re.search(r'^[^\s#]', body, re.M)  # 次のトップレベル（volumes: など）
    if end:
        body = body[:end.start()]
    heads = list(_SERVICE.finditer(body))
    out = {}
    for i, m in enumerate(heads):
        stop = heads[i + 1].start() if i + 1 < len(heads) else len(body)
        out[m.group(1)] = body[m.end():stop]
    return out


def placement_problems(compose_text: str,
                       required: dict[str, tuple[str, ...]] = REQUIRED_IN) -> list[str]:
    blocks = service_blocks(compose_text)
    out = []
    for name, services in sorted(required.items()):
        for svc in services:
            if svc not in blocks:
                out.append(f'サービス {svc} が docker-compose.yml にありません'
                           f'（{name} の届け先として登録されています）')
                continue
            if not re.search(r'^\s+' + re.escape(name) + r'\s*:', blocks[svc], re.M):
                out.append(f'{name} が {svc} に渡っていません。**.env に書いても'
                           f' {svc} には届きません**')
    return out


def duplicate_problems(text: str) -> list[str]:
    """同じ変数が 2 回以上書かれていないこと。

    **`source .env` は後勝ちで、先に書いた方が黙って捨てられます。**
    値が違えば「設定したのに効かない」になり、原因は行番号を見るまで
    分かりません。

    実測 (2026-09-24): 6 件が重複していました。うち `JWT_SECRET` は
    **値が違う 2 行**（`dev-jwt-secret-...` と `change-me-in-production-...`）で、
    後者だけが効きます。1 件は私が #1214 で既存行を見落として足したものです。
    """
    seen: dict[str, int] = {}
    dups: list[str] = []
    for i, line in enumerate(text.split(chr(10)), 1):
        m = re.match(r'^([A-Z][A-Z0-9_]*)\s*=', line)
        if not m:
            continue
        name = m.group(1)
        if name in seen:
            dups.append(
                f'{name} が {seen[name]} 行目と {i} 行目に二重にあります。'
                '**`source .env` は後勝ちなので、先の行は黙って捨てられます** ——'
                '値が違うと「設定したのに効かない」になります')
        else:
            seen[name] = i
    return dups


def declared_with_lines(body: str) -> dict[str, int]:
    """`.env.example` で実際に宣言されている名前 → 行番号。

    **コメントアウト（`# VAR=`）は数えません。** 「値を空にしたい」の
    書き方なので、渡されていないことを責める対象ではありません。
    """
    out: dict[str, int] = {}
    for i, line in enumerate(body.splitlines(), 1):
        m = re.match(r'([A-Z][A-Z0-9_]*)\s*=', line)
        if m:
            out.setdefault(m.group(1), i)
    return out


def unused_problems(declared_lines: dict[str, int], touched: set[str],
                    consumed: set[str] | None = None) -> list[str]:
    """.env.example に在るが、どの compose も触らない名前。

    **この検査の本来の向き（抜け）の逆です。** 書く場所は示されているのに、
    **書いても誰にも届きません。**

    実測 (2026-11-11): 164 件のうち 5 件。`AZURE_TENANT_ID` /
    `AZURE_CLIENT_ID` / `AZURE_CLIENT_SECRET` / `GCP_PROJECT_ID` は
    「Cloud Monitoring」節に並んでいたが、収集側（internal/cloud/poller.go の
    pollAzure / pollGCP）は **DB の `cloud_integrations.config` しか読まない**。
    `OTEL_SERVICE_NAME` は 2 本の文書が「設定せよ」と書いているのに、
    compose が渡していなかった。

    **秘密を扱う欄は、効かないだけでは済みません。** client secret や鍵の
    パスがサーバのファイルに残り、見返りはゼロです。

    ★`AZURE_*` の 3 件は、**Windows ドライバ本番署名の CI secret と同じ名前**
    でした。信頼領域の違うものが同じ名前の箱に同居します。
    """
    consumed = consumed or set()
    out = []
    for name, line in sorted(declared_lines.items()):
        if name in touched or name in consumed or name in INTERNAL or name in UNUSED_OK:
            continue
        out.append(
            f'.env.example:{line} の {name} を、どの compose も渡していません。'
            '**書いても届きません** —— 読む経路が別に在るなら、そこを指す'
            'コメントに置き換えてください（秘密を扱う欄なら、効かないまま'
            'サーバのファイルに残ります）')
    return out


def compose_ignores(declared_lines: dict[str, int], touched: set[str],
                    consumed: set[str]) -> list[str]:
    """**docker では `.env` の値が届かないが、docker 以外では効く**もの。

    落としません（読む者が実在する）。**ただし黙らせません** —— `.env` を
    編集した人から見れば「設定したのに効かない」であり、この検査の一族が
    何度も踏んできた形そのものです。

    実測 (2026-11-11): 5 件。4 件は `.env.example` 側がホストのパス
    （`./certs` など）で compose 側がコンテナのパス（`/certs`）という
    対で、`deploy/local/run-native.sh` 用。`PGPASSWORD` だけは別物で、
    **compose が `POSTGRES_PASSWORD` から値を入れる**ので、`PGPASSWORD`
    だけ強くしても DB の実パスワードは変わらない。
    """
    return [f'.env.example:{line} の {name}'
            for name, line in sorted(declared_lines.items())
            if name not in touched and name in consumed]


def other_compose_problems(files: dict[str, str], declared: set[str]) -> list[str]:
    """`docker-compose.yml` 以外の compose が要求する env の未記載。

    本体は `problems()` が見ます。ここは残りの 9 本です。**素通し（`- VAR`）は
    既定値を持てない**ので、未記載なら必ず落とします。
    """
    out = []
    for path, text in sorted(files.items()):
        if path == 'docker-compose.yml':
            continue
        need = dict(compose_refs(text))
        for name in _PASS.findall(text):
            need.setdefault(name, None)
        for name, default in sorted(need.items()):
            if name in declared or name in INTERNAL:
                continue
            if default not in (None, ''):
                continue
            out.append(
                f'{path} が {name} を要求していますが、.env.example に行が'
                'ありません。**既定値も無いので、未設定だとその機能は黙って'
                '死にます**（この検査は 2026-11-11 まで本体 1 本しか見て'
                'いませんでした）')
    return out


# ── env_file: 1 つの値が複数サービスへ同時に配られる経路 ──────────────
#
# **`env_file:` を持つのは `deploy/docker-compose.prod.yml` だけ**です
# （実測 2026-11-11: api / detection / ingestion の 3 つ。他の 9 本は 0）。
# この経路は root の compose と**意味が逆**になります:
#
#       root    名前ごとに「どのサービスへ渡すか」を compose が書く
#       prod    `.env.prod` の **全部** が 3 サービスへそのまま行く
#
# そのため prod では、root には無い 2 つの壊れ方が起きます。
#
#   A) `environment:` が同じ名前を書いていると、env_file の値は**捨てられる**
#      （compose の仕様。この compose 自身が 199 行目でそう注記している）
#   B) 1 つのサービスにとって**空でなければ壊れる**名前を宣言すると、
#      他のサービスには正しくても、そのサービスだけが死ぬ
PROD_COMPOSE = os.path.join(ROOT, 'deploy', 'docker-compose.prod.yml')
PROD_EXAMPLE = os.path.join(ROOT, 'deploy', '.env.prod.example')
PROD_ENVFILE_FLOOR = 2   # 実測 2026-11-22: api / detection。ingestion は #2061 で
                         # env_file をやめた（.env.prod の秘密を 9091 の口に渡さない。
                         # internal/envcheck/ingestion_db_credentials_test.go が固定）
PROD_DECL_FLOOR = 40     # 実測 2026-11-11: 51 件

# B) の表。**載せるのは「空でなければ壊れる」名前だけ**です。
# 「書いても効かない」だけのものは A) が機械的に見つけるので、ここには書きません。
ENVFILE_MUST_NOT_DECLARE: dict[str, str] = {
    'CA_CERT_FILE':
        'ingestion は /certs を載せません（ca.key を渡さないため、'
        'compose は server.crt / server.key の 2 ファイルだけを /tls に載せる）。'
        '空でないと os.ReadFile が失敗し、TLS_ENABLED=true の既定では'
        '取り込み口が起動を拒否します（server/cmd/ingestion/tls.go）。'
        'api は CERT_DIR=/certs から /certs/ca.crt を導くので、書く必要がありません',
}

_PROD_SVC = re.compile(r'^  ([a-z0-9][a-z0-9_-]*):\s*$')
_PROD_KEY = re.compile(r'^    ([a-z_]+):\s*$')
_PROD_ENV = re.compile(r'^      ([A-Z][A-Z0-9_]*):\s*(.*?)\s*$')
_PROD_ITEM = re.compile(r'^      -\s*(\S+)')


def envfile_services(text: str) -> dict[str, dict[str, str]]:
    """`env_file:` を持つ service -> その `environment:` の宛先キーと右辺。

    **`environment:` を持たない service も空の辞書で返します。** 「env_file は
    あるが environment は無い」は正常な状態なので、ここで落としてはいけません。
    """
    out: dict[str, dict[str, str]] = {}
    env: dict[str, dict[str, str]] = {}
    svc = None
    where = None
    for line in text.replace('\r', '').split('\n'):
        m = _PROD_SVC.match(line)
        if m:
            svc, where = m.group(1), None
            continue
        m = _PROD_KEY.match(line)
        if m:
            where = m.group(1)
            if svc and where == 'env_file':
                out.setdefault(svc, {})
            continue
        if re.match(r'^    [a-z_]+:', line):
            where = None
            continue
        if svc is None:
            continue
        if where == 'environment':
            m = _PROD_ENV.match(line)
            if m:
                env.setdefault(svc, {})[m.group(1)] = m.group(2)
    for svc in out:
        out[svc] = env.get(svc, {})
    return out


def envfile_problems(prod_text: str, prod_decl: dict[str, int]) -> list[str]:
    """`env_file:` で配られるテンプレートの、効かない宣言と壊す宣言。"""
    out = []
    rel = 'deploy/.env.prod.example'
    services = envfile_services(prod_text)
    for svc, env in sorted(services.items()):
        for name, raw in sorted(env.items()):
            if name not in prod_decl:
                continue
            # **空での上書きは「このサービスには渡さない」という宣言です。**
            # 他の env_file のサービスが値をそのまま受け取るなら、書いた値は
            # 捨てられていません（detection に所有者の資格情報を渡さない —— #2061 の続き）。
            if raw in ('""', "''") and any(
                    name not in other for o, other in services.items() if o != svc):
                continue
            out.append(
                f'{rel}:{prod_decl[name]} が {name} を宣言していますが、'
                f'deploy/docker-compose.prod.yml の {svc} が `environment:` で'
                f'`{name}: {raw}` と書いています。**`environment:` は '
                '`env_file:` より強いので、ここに書いた値は捨てられます** ——'
                '書く場所が示されているのに効かない欄は、書いた人には'
                '区別がつきません')
    for name, why in sorted(ENVFILE_MUST_NOT_DECLARE.items()):
        if name in prod_decl:
            out.append(
                f'{rel}:{prod_decl[name]} が {name} を宣言しています。'
                f'**この .env.prod は 3 サービスへそのまま配られます**: {why}')
    return out


# ── 中身が注記だけのブロック ──────────────────────────────────────
#
# YAML では null になり、compose は `must be a mapping` でファイルごと
# 受け付けません。**項目を全部消してコメントだけ残した**ときに起きます。
#
# 実測 (2026-11-11): #1880 で `NEXTAUTH_*` を外したとき、
# `deploy/docker-compose.prod.yml` の frontend がこの形になり、
# **prod の compose がファイルごと無効**になっていた。CI は compose を
# 1 本も検証していないので（`docker compose config` の呼び出しが 0）、
# 緑のまま main に入った。
_YAML_BLOCKS = ('environment', 'args', 'labels', 'volumes', 'ports',
                'env_file', 'command', 'depends_on', 'networks',
                'secrets', 'configs', 'expose', 'extra_hosts')


def empty_block_problems(files: dict[str, str]) -> list[str]:
    out = []
    for path, text in sorted(files.items()):
        lines = text.replace('\r', '').split('\n')
        for i, line in enumerate(lines):
            m = re.match(r'^(\s*)([a-z_]+):\s*$', line)
            if not m or m.group(2) not in _YAML_BLOCKS:
                continue
            indent = len(m.group(1))
            filled = False
            for nxt in lines[i + 1:]:
                if not nxt.strip():
                    continue
                if len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                if nxt.strip().startswith('#'):
                    continue
                filled = True
                break
            if not filled:
                out.append(
                    f'{path}:{i + 1} の `{m.group(2)}:` は中身が注記だけです。'
                    '**YAML では null になり、compose は '
                    '`must be a mapping` でこのファイルごと受け付けません** ——'
                    '項目を全部消すなら、キーも消すこと')
    return out


# ── 3 つ目の向き: Go のコードが読む env に、書く場所があるか ────────────
#
# 上の 2 方向は「compose → .env.example」と「.env.example → compose/コード」。
# **「コード → compose」が無かった。** 新しい `os.Getenv` は、compose に
# 1 行も足さずに入れられ、docker の運用では値を入れる手段が無いまま黙って
# 既定値で動く（P4-26。2026-09-24 に手で 1 回監査しただけで、腐らせない
# 仕組みが無かった）。
#
# **読み方の形は 1 つではない。** 実測 (2026-12-09、server):
#
#     os.Getenv("X") / os.LookupEnv("X")     直書き
#     os.Getenv(someConst)                    定数経由（同じパッケージ／pkg.Const）
#     getEnv("X", 既定) / config.Bool("X",…)  ヘルパ経由（ヘルパのヘルパも）
#     fromEnv(os.Getenv) → getenv(envX)       関数値として渡す（internal/geoip）
#     getEnv(r.envVar, …)                     表駆動（cmd/api/servicerole.go）
#
# ヘルパの名前を手で並べると、次のヘルパで黙って取りこぼす。だから
# **「引数をそのまま os.Getenv（か既知の読み手）へ渡す関数」を読み手として
# 不動点まで自動で増やす。** 解決できない引数（表駆動など）は黙って捨てず、
# `GO_ENV_INDIRECT` に載っていなければ落とす。

GO_SERVICE_ROOTS = ('server/cmd/api', 'server/cmd/ingestion',
                    'server/cmd/detection', 'server/cmd/updater')
_GO_MODULES = {'github.com/edr-platform/server': 'server',
               'github.com/edr-platform/agent': 'agent'}

# 走査が壊れていないことの下限。**上限ではありません。**
GO_READS_FLOOR = 150      # 実測 2026-12-09: server の Go が読む名前 196 件
GO_HELPERS_FLOOR = 12     # 実測 2026-12-09: os 以外の読み手 19 個
GO_REACH_FLOOR = 60       # 実測 2026-12-09: 4 サービスから届くパッケージ 95 個

# **形ごとの「必ず見つかるはず」の囮。** それぞれ**その形でしか読まれていない**
# 名前を選んである（2026-12-09 実測）。形の 1 つを落とす変異は、下限を
# すり抜けても（件数は少し減るだけ）ここで捕まる。
GO_FORM_CANARIES: dict[str, str] = {
    'API_PORT': 'ヘルパ経由（cmd/api の getEnv("API_PORT", …)）',
    'INGESTION_TLS_ENABLED':
        '別名で import したパッケージのヘルパ（edrconfig.IngestionTLS(…)）',
    'EDR_BEACON_EXCLUDE_CIDRS': '定数経由（os.Getenv(beaconExcludeEnv)）',
    'GEOIP_PROVIDER': '関数値として渡す（fromEnv(os.Getenv) → getenv(envProvider)）',
}
# 表駆動（GO_ENV_INDIRECT）は名前の囮にできない —— servicerole.go の 2 つの名前は
# ingestion / detection が getEnv でも直に読むので、表を落としても名前は残る。
# 代わりに `resolve_indirect` が「表の行がもう現れない」を落とす。

# 解決できない読み方。**(ファイル, 引数の式) → 実際に読む名前。**
# `main()` が、名前がそのファイルに文字列として在ることを確かめる。
# 使われなくなった行も落とす（表が嘘を言い続けないように）。
GO_ENV_INDIRECT: dict[tuple[str, str], tuple[str, ...]] = {
    ('server/cmd/api/servicerole.go', 'r.envVar'):
        ('INGEST_DB_PASSWORD_FILE', 'DETECT_DB_PASSWORD_FILE'),
}

_GO_TOKEN = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`[^`]*`', re.S)
_GO_SKIP_BUILD = re.compile(r'^//go:build\s+(windows|darwin|ignore|integration)\b', re.M)


def go_strip_comments(src: str) -> str:
    """コメントを空白に置き換える（文字列は残す。行番号は変えない）。

    **コメントの中の `os.Getenv("X")` を数えないため。** 注記に同じ文字列が
    あれば満たされる検査になる（台帳 P4-22 の形）。
    """
    def repl(m: re.Match) -> str:
        t = m.group(0)
        return t if t[0] in '"\'`' else re.sub(r'[^\n]', ' ', t)
    return _GO_TOKEN.sub(repl, src)


def go_sources(top: str) -> dict[str, str]:
    """`top`（server / agent）配下の、試験でない .go を返す（コメント除去済み）。

    **windows / darwin 専用と、`ignore` / `integration` のタグ付きは除く。**
    サービスは Linux のコンテナで動くので、そこで読まれない名前を数えない。
    """
    out: dict[str, str] = {}
    base = os.path.join(ROOT, top)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames
                       if d not in _WALK_SKIP and d not in ('testdata',)]
        for fn in filenames:
            if not fn.endswith('.go') or fn.endswith('_test.go'):
                continue
            if fn.endswith(('_windows.go', '_darwin.go')):
                continue
            full = os.path.join(dirpath, fn)
            with open(full, encoding='utf-8', errors='ignore') as fh:
                raw = fh.read()
            if _GO_SKIP_BUILD.search(raw):
                continue
            rel = os.path.relpath(full, ROOT).replace(os.sep, '/')
            out[rel] = go_strip_comments(raw)
    return out


def _go_pkg(rel: str) -> str:
    return rel.rsplit('/', 1)[0]


_GO_IMP_BLOCK = re.compile(r'^import\s*\((.*?)^\)', re.M | re.S)
_GO_IMP_ONE = re.compile(r'^import\s+(\w+\s+)?"([^"]+)"', re.M)
_GO_IMP_LINE = re.compile(r'^\s*(\w+|\.)?\s*"([^"]+)"', re.M)


def _go_imports(src: str) -> dict[str, str]:
    """別名 → import パス。"""
    out = {}
    for block in _GO_IMP_BLOCK.findall(src):
        for alias, path in _GO_IMP_LINE.findall(block):
            out[alias or path.rsplit('/', 1)[-1]] = path
    for alias, path in _GO_IMP_ONE.findall(src):
        out[(alias or '').strip() or path.rsplit('/', 1)[-1]] = path
    return out


def _go_dir(path: str) -> str | None:
    """import パス → repo 内のディレクトリ（この repo のモジュールでなければ None）。"""
    if path == 'os':
        return 'os'
    for mod, top in _GO_MODULES.items():
        if path == mod or path.startswith(mod + '/'):
            return top + path[len(mod):]
    return None


def go_reach(files: dict[str, str], roots: tuple[str, ...]) -> set[str]:
    """`roots` から import で届くパッケージ（ディレクトリ）。"""
    by_pkg: dict[str, list[str]] = {}
    for rel in files:
        by_pkg.setdefault(_go_pkg(rel), []).append(rel)
    seen: set[str] = set()
    stack = list(roots)
    while stack:
        d = stack.pop()
        if d in seen or d not in by_pkg:
            continue
        seen.add(d)
        for rel in by_pkg[d]:
            for path in _go_imports(files[rel]).values():
                dd = _go_dir(path)
                if dd and dd != 'os':
                    stack.append(dd)
    return seen


_GO_BRACKET = re.compile(r'[(){}]|"(?:\.|[^"\\n])*"|\'(?:\.|[^\'\\n])*\'|`[^`]*`')


def _go_close(s: str, i: int, o: str, c: str) -> int:
    """`s[i]` の `o` に対応する `c` の位置（文字列は飛ばす）。無ければ -1。"""
    depth = 0
    for m in _GO_BRACKET.finditer(s, i):
        t = m.group(0)
        if t == o:
            depth += 1
        elif t == c:
            depth -= 1
            if depth == 0:
                return m.start()
    return -1


def _go_split(s: str) -> list[str]:
    """引数並びを最上位のカンマで割る。"""
    parts, cur, depth, i, n = [], [], 0, 0, len(s)
    while i < n:
        ch = s[i]
        if ch in '"\'`':
            k = i + 1
            while k < n and s[k] != ch:
                k += 2 if (s[k] == '\\' and ch != '`') else 1
            cur.append(s[i:k + 1])
            i = k + 1
            continue
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == ',' and depth == 0:
            parts.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    if ''.join(cur).strip():
        parts.append(''.join(cur).strip())
    return parts


def _go_params(plist: str) -> list[str]:
    """`key, fallback string, n int` → ['key', 'fallback', 'n']（グループ化を展開）。"""
    names: list[str] = []
    pending: list[str] = []
    for item in _go_split(plist):
        bits = item.split(None, 1)
        if len(bits) == 2 and re.fullmatch(r'[A-Za-z_]\w*', bits[0]):
            names += pending + [bits[0]]
            pending = []
        else:
            pending.append(item)
    return names + pending


_GO_FUNC = re.compile(
    r'^func\s*(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\(', re.M)
_GO_STR = re.compile(r'"([A-Z][A-Z0-9_]*)"')
_GO_CONST_LHS = re.compile(r'([A-Za-z_]\w*)[ \t]*(?:string[ \t]*)?:?=$')
_GO_CALL_AT = re.compile(r'([A-Za-z_]\w*)\s*\(')
_GO_OS_VALUE = re.compile(r'\bos\.(?:Getenv|LookupEnv)\b(?!\s*\()')
_GO_DEF_BEFORE = re.compile(r'\bfunc\s*(?:\([^()]*\)\s*)?$')
_GO_QUAL_BEFORE = re.compile(r'([A-Za-z_]\w*)\s*\.\s*$')


def go_env_reads(files: dict[str, str]) -> tuple[dict[str, set[str]],
                                                   list[tuple[str, str]], int]:
    """Go が読む env 名 → 読んでいるファイル、解決できなかった (ファイル, 式)、
    見つけた読み手（os 以外）の数。

    **読み手は不動点まで増やす。** 「引数をそのまま既知の読み手へ渡す関数」は
    読み手になる（`getEnv` → `os.Getenv`、`config.Bool` → `os.Getenv`、
    ヘルパのヘルパも）。`F(os.Getenv)` と関数値で渡された引数も読み手になる。
    """
    imps = {rel: _go_imports(s) for rel, s in files.items()}
    # 定数: `ident = "NAME"`（const / var のどちらも。文字列から逆に引く方が速い）
    consts: dict[tuple[str, str], set[str]] = {}
    for rel, s in files.items():
        for m in _GO_STR.finditer(s):
            pre = s[max(0, m.start() - 80):m.start()].rstrip(' \t')
            # `==` `!=` `<=` `>=` は比較。`:=` は局所変数だが、同じ形で読むので数える
            if not pre.endswith('=') or pre[-2:-1] in ('=', '!', '<', '>'):
                continue
            lhs = _GO_CONST_LHS.search(pre)
            if lhs:
                consts.setdefault((_go_pkg(rel), lhs.group(1)), set()).add(m.group(1))

    # 関数: ファイルごとに (本体の始め, 終わり, キー, 引数名)。トップレベルの
    # func は入れ子にならないので、位置から二分探索で囲む関数を引ける。
    spans: dict[str, list[tuple[int, int, tuple[str, str], list[str]]]] = {}
    by_key: dict[tuple[str, str], list[list[str]]] = {}
    for rel, s in files.items():
        for m in _GO_FUNC.finditer(s):
            po = m.end() - 1
            pc = _go_close(s, po, '(', ')')
            if pc < 0:
                continue
            bo = s.find('{', pc)
            bc = _go_close(s, bo, '{', '}') if bo >= 0 else -1
            if bc < 0:
                continue
            key = (_go_pkg(rel), m.group(1))
            params = _go_params(s[po + 1:pc])
            spans.setdefault(rel, []).append((bo, bc, key, params))
            by_key.setdefault(key, []).append(params)
    starts = {rel: [x[0] for x in v] for rel, v in spans.items()}

    def enclosing(rel: str, pos: int):
        i = bisect.bisect_right(starts.get(rel, []), pos) - 1
        if i >= 0 and spans[rel][i][0] <= pos <= spans[rel][i][1]:
            return spans[rel][i]
        return None

    def key_of(rel: str, q: str | None, name: str) -> tuple[str, str]:
        if q and q in imps[rel]:
            return (_go_dir(imps[rel][q]) or '?', name)
        # 修飾なし、または値のメソッド呼び出し（同じパッケージのメソッドと見なす）
        return (_go_pkg(rel), name)

    def calls(names: set[str]):
        """名前が `names` のどれかである呼び出しを全ファイルから。定義は除く。"""
        # 名前ごとに str.find で探す（選言の正規表現は全位置で試すので遅い）
        for rel, s in files.items():
            for name in names:
                j = s.find(name)
                while j >= 0:
                    st, j = j, s.find(name, j + 1)
                    m = _GO_CALL_AT.match(s, st)
                    if not m or m.group(1) != name:
                        continue
                    if st and (s[st - 1].isalnum() or s[st - 1] == '_'):
                        continue
                    pre = s[max(0, st - 80):st]
                    if _GO_DEF_BEFORE.search(pre):
                        continue
                    q = _GO_QUAL_BEFORE.search(pre)
                    o = m.end() - 1
                    c = _go_close(s, o, '(', ')')
                    if c < 0:
                        continue
                    yield (rel, st, key_of(rel, q.group(1) if q else None, name),
                           _go_split(s[o + 1:c]))

    readers: dict[tuple[str, str], set[int]] = {('os', 'Getenv'): {0}, ('os', 'LookupEnv'): {0}}
    fsinks: dict[tuple[str, str], set[str]] = {}   # 関数 → getenv を受ける引数名

    def sink_idx(tkey: tuple[str, str], f) -> set[int]:
        if tkey in readers:
            return readers[tkey]
        if f and tkey == (f[2][0], tkey[1]) and tkey[1] in fsinks.get(f[2], ()):
            return {0}
        return set()

    def all_names() -> set[str]:
        return {k[1] for k in readers} | {p for ps in fsinks.values() for p in ps}

    changed = True
    while changed:
        changed = False
        for rel, pos, tkey, args in calls(all_names()):
            f = enclosing(rel, pos)
            if not f:
                continue
            for i in sink_idx(tkey, f):
                if i < len(args) and args[i] in f[3]:
                    pi = f[3].index(args[i])
                    if pi not in readers.get(f[2], set()):
                        readers.setdefault(f[2], set()).add(pi)
                        changed = True
        # `F(os.Getenv)` —— 関数値で渡された引数を、F の中の読み手にする
        for rel, s in files.items():
            for m in _GO_OS_VALUE.finditer(s):
                depth, j = 0, m.start() - 1
                while j >= 0:
                    if s[j] == ')':
                        depth += 1
                    elif s[j] == '(':
                        if depth == 0:
                            break
                        depth -= 1
                    j -= 1
                cm = re.search(r'(?:([A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*$', s[max(0, j - 80):max(0, j)])
                if j < 0 or not cm:
                    continue
                args = _go_split(s[j + 1:_go_close(s, j, '(', ')')])
                idx = next((k for k, a in enumerate(args)
                            if re.fullmatch(r'os\.(?:Getenv|LookupEnv)', a)), None)
                tkey = key_of(rel, cm.group(1), cm.group(2))
                for params in by_key.get(tkey, []):
                    if idx is not None and idx < len(params):
                        if params[idx] not in fsinks.setdefault(tkey, set()):
                            fsinks[tkey].add(params[idx])
                            changed = True

    def resolve(arg: str, rel: str) -> set[str] | None:
        m = re.fullmatch(r'"([A-Z][A-Z0-9_]*)"', arg)
        if m:
            return {m.group(1)}
        m = re.fullmatch(r'([A-Za-z_]\w*)', arg)
        if m:
            return consts.get((_go_pkg(rel), m.group(1)))
        m = re.fullmatch(r'([A-Za-z_]\w*)\.([A-Za-z_]\w*)', arg)
        if m and m.group(1) in imps[rel]:
            return consts.get((_go_dir(imps[rel][m.group(1)]) or '?', m.group(2)))
        return None

    reads: dict[str, set[str]] = {}
    unresolved: list[tuple[str, str]] = []
    for rel, pos, tkey, args in calls(all_names()):
        f = enclosing(rel, pos)        # None ならパッケージ水準（`var x = os.Getenv(…)`）
        for i in sink_idx(tkey, f):
            if i >= len(args):
                continue
            got = resolve(args[i], rel)
            if got:
                for v in got:
                    reads.setdefault(v, set()).add(rel)
            elif not (f and args[i] in f[3]):   # 引数の素通し（ヘルパ本体）は除く
                unresolved.append((rel, args[i]))
    # 読み手の数（os 以外のヘルパ ＋ 関数値で getenv を受ける引数）
    n_helpers = sum(1 for k in readers if k[0] != 'os') + sum(len(v) for v in fsinks.values())
    return reads, unresolved, n_helpers


_ENV_HEAD = re.compile(r'^[ \t]*environment:[ \t]*(?:#.*)?$')
_ANCHOR_HEAD = re.compile(r'^[ \t]*[\w.-]+:[ \t]*&([\w-]+)[ \t]*(?:#.*)?$')
_MERGE_REF = re.compile(r'^[ \t]*<<:[ \t]*\*([\w-]+)')
_ENV_KEY = re.compile(r'^[ \t]*(?:-[ \t]*)?([A-Z][A-Z0-9_]*)[ \t]*(?:[:=]|$)')


def _compose_env_blocks(text: str) -> list[list[str]]:
    """`environment:` の下の行の塊と、そこへ `<<: *名前` で差し込まれる
    アンカーの塊を返す（`x-common-env: &common-env` の形）。"""
    lines = text.splitlines()

    def block(i: int) -> list[str]:
        ind = len(lines[i]) - len(lines[i].lstrip())
        out = []
        for ln in lines[i + 1:]:
            s = ln.strip()
            if not s or s.startswith('#'):
                continue
            if len(ln) - len(ln.lstrip()) <= ind:
                break
            out.append(ln)
        return out

    env, anchors = [], {}
    for i, ln in enumerate(lines):
        if _ENV_HEAD.match(ln):
            env.append(block(i))
        if m := _ANCHOR_HEAD.match(ln):
            anchors[m.group(1)] = block(i)
    merged = [anchors[m.group(1)] for b in env for ln in b
              if (m := _MERGE_REF.match(ln)) and m.group(1) in anchors]
    return env + merged


def compose_delivers(files: dict[str, str]) -> set[str]:
    """**コンテナに値が入る名前**（どれか 1 本の compose で）。

    数えるのは **`environment:` の宛先キーと素通しだけ**（`VAR: 値` /
    `- VAR=値` / `- VAR`。`<<: *アンカー` で差し込まれる塊も）。ここで問うのは
    「コードが読む名前に、コンテナの中で値が入るか」なので、固定値でも「入る」。

    ★**補間（`${VAR}`）の名前は数えない。** `compose_touches` の「`.env` の値が
    使われる」とは別の問いで、`ports:` の `${API_PORT:-8080}` や
    `ACTUAL: ${OTHER:-}` の `OTHER` はコンテナの env に入らない。数えると、
    名前がポートや画像タグに出ているだけで「届く」と読み、配線漏れを黙って
    通す（Codex の指摘 P2、#2359。実際に `API_PORT` がこれで例外表を素通りしていた）。
    """
    out: set[str] = set()
    for text in files.values():
        for b in _compose_env_blocks(text):
            for ln in b:
                if m := _ENV_KEY.match(ln):
                    out.add(m.group(1))
    return out


# 3 つ目の向きの例外。**名前 → 理由。** compose に渡す場所が無くて正しいもの。
#
# `main()` が、**ここの名前を server の Go が今も読んでいること**を確かめる。
# 読まれなくなった名前を残すと、表が「意図した既定」と嘘を言い続ける。
#
# 実測 (2026-12-09): 4 サービスが読むのに compose が値を入れない名前は 21 件。
# 4 件は運用つまみで compose へ足した（FORENSICS_JOB_TIMEOUT・EDR_STATEFUL_STANDBY
# ほか 2 件）。残る 17 件がここ（API_PORT は Codex の指摘 P2 で数え方を直して見えた分）。
CODE_ENV_OK: dict[str, str] = {
    # ── compose のボリューム配置と対で決まる、コンテナ内のパスと口 ──
    # .env で変えると、ボリュームの載せ先と食い違って壊れる。変えるなら
    # compose の volumes: と一緒に書き換える（それは .env の仕事ではない）。
    'CA_CERT_FILE':
        'api は CERT_DIR（compose が /certs を渡す）から /certs/ca.crt を導く。'
        'ingestion は空が正（/certs を載せない。ENVFILE_MUST_NOT_DECLARE と同じ理由）',
    'CA_KEY_FILE':
        'api は CERT_DIR から /certs/ca.key を導く。ca.key を持つのは api だけ',
    'CA_SIGNER_ADDR':
        '既定 :8092 は compose の CA_SIGNER_URL（http://api:8092）と対。'
        'ports: に出さないことが前提（cmd/api/casigner.go の注記）',
    'CA_SIGNER_TOKEN':
        '共有鍵は api が自動生成し、ボリューム（ca_signer）で ingestion へ渡す。'
        '.env に置くと秘密がファイルに 1 つ増えるだけ',
    'CA_SIGNER_TOKEN_FILE':
        '既定のパスが compose の ca_signer ボリュームの載せ先と一致している',
    'INGEST_DB_PASSWORD_FILE':
        '既定 /run/edr-signer/ingest-db-password が compose のボリュームと一致。'
        'api が書き、ingestion が読む（docker-compose.yml の ingestion の注記）',
    'DETECT_DB_PASSWORD_FILE':
        '既定 /run/edr-detect-db/detect-db-password が compose のボリュームと一致。'
        'api が書き、detection が読む（cmd/api/servicerole.go）',
    'NATS_PASSWORD':
        'compose は NATS_PASSWORD_FILE（secrets の /run/secrets/nats_<サービス>_password）で渡す。'
        '環境変数で渡すと ingestion に秘密が入る（envcheck の TestNATSRequiresCredentialsAndOnlyAPICanCommand '
        'が compose に置くことを断る）。これは compose を使わない経路（k8s・helm・手元の go run）の代替で、'
        '値は .env の NATS_<サービス>_PASSWORD（.env.example にある）と同じもの',
    'AWAIT_MIGRATIONS_TIMEOUT':
        'k8s / helm の api の initContainer（`api-server await-migrations`）だけが読む待ち時間。'
        'compose は api の起動時に migration を当てる（RUN_MIGRATIONS=true）ので、この'
        'サブコマンドを走らせない（server/cmd/api/migrate_cmd.go、台帳 P5-54）',
    'MIGRATE_DB_WAIT':
        'k8s / helm の migrate の Job と await-migrations が DB を待つ時間。compose は '
        'depends_on: service_healthy で postgres を待ち、このサブコマンドを走らせない'
        '（server/cmd/api/migrate_cmd.go、台帳 P5-54）',
    'METRICS_PORT':
        'deploy/prometheus.yml が detection:8081・ingestion:8082 を固定で書き、'
        'healthcheck も固定。変えると取れなくなる（docker-compose.yml の detection の注記）',
    'UPDATER_METRICS_ADDR':
        ':9095 を Prometheus が固定で取りに行く。変えると EDRUpdaterMetricsAbsent が'
        '鳴る（deploy/prometheus/rules/edr-infra-alerts.yml がこの名前を案内する）',
    'DOCKER_HOST':
        'docker クライアントの標準の変数。compose は /var/run/docker.sock を'
        '既定の場所へ載せるので、未設定が正（internal/updater/container_health.go）',
    'GODEBUG':
        'Go のランタイムの変数。コードは http2client=0 を検出するために読むだけ'
        '（internal/mdm/apns_push.go。APNs は HTTP/2 必須）',
    # ── 開発・試験専用。書く場所を作ること自体が誤設定の入口になる ──
    # docker-compose.yml の api の注記「意図して外したもの」と同じ並び。
    'DISABLE_LOGIN_RATE_LIMIT':
        '"Never enable in production" の開発用。CI の integration.yml が直に渡す',
    'EDR_SSO_STUB':
        'SSO を迂回する開発用のバックドア（台帳 P1-3）。本番で立てない',
    'EDR_SSO_STUB_CONFIRM_INSECURE':
        'EDR_SSO_STUB の二重 opt-in の確認側（台帳 P1-3）',
    'E2E_MFA_PASSWORD':
        'E2E の MFA 利用者の初期パスワード。SEED_E2E_MFA_USER=true のときだけ読む',
    'SEED_E2E_MFA_USER':
        'E2E の MFA 利用者を作る。本番で作らないための門（CI の integration.yml が渡す）',
    # ── わざと渡さない（compose が理由を書いている）──
    'API_PORT':
        '.env では公開側の口（ports: の左）だけを決める。コンテナ内は常に 8080 で、'
        '渡すと cmd/api がその値で待ち受けて ports: の右（8080）と食い違う'
        '（docker-compose.yml の api の「API_PORT をコンテナに渡しません」）',
}


def resolve_indirect(reads: dict[str, set[str]], unresolved: list[tuple[str, str]],
                     files: dict[str, str],
                     table: dict[tuple[str, str], tuple[str, ...]] | None = None
                     ) -> list[str]:
    """解決できなかった読み方を `GO_ENV_INDIRECT` で名前に直し、`reads` に足す。

    **表に無い読み方は落とす。** 黙って捨てると、その形で読まれる名前が
    この向きの検査から丸ごと消える（取りこぼしが緑に見える形）。
    """
    table = GO_ENV_INDIRECT if table is None else table
    out = []
    seen = set()
    for rel, expr in unresolved:
        if (rel, expr) in seen:
            continue
        seen.add((rel, expr))
        names = table.get((rel, expr))
        if names is None:
            out.append(
                f'{rel} が env を `{expr}` で読んでいますが、名前を解決できません。'
                '**この読み方で読まれる名前は、この検査から見えません** —— '
                'GO_ENV_INDIRECT に (ファイル, 式) → 名前 を足すか、定数で読む形にする')
            continue
        for n in names:
            if f'"{n}"' not in files.get(rel, ''):
                out.append(f'GO_ENV_INDIRECT の {n} が {rel} に文字列として'
                           'ありません。表が実物と食い違っています')
            reads.setdefault(n, set()).add(rel)
    for key in sorted(set(table) - seen):
        out.append(f'GO_ENV_INDIRECT の {key[0]} の `{key[1]}` は、もう解決できない'
                   '読み方として現れません。**表から外すこと**（嘘を言い続ける）')
    return out


def code_env_problems(reads: dict[str, set[str]], reach: set[str],
                      delivered: set[str],
                      ok: dict[str, str] | None = None,
                      public: bool = False) -> list[str]:
    """4 サービスのどれかが読むのに、どの compose もコンテナへ値を入れない名前。

    **例外表の名前は、今も読まれていること。** 読まれなくなった名前を残すと、
    表が「意図した既定」と嘘を言い続ける（`UNUSED_OK` と同じ作法）。
    """
    ok = CODE_ENV_OK if ok is None else ok
    out = []
    for name, why in sorted(ok.items()):
        if not why.strip():
            out.append(f'CODE_ENV_OK の {name} に理由がありません')
        # 公開版では、読み手のコード（updater・mdm など）を切り出しが落とすので
        # 「もう読んでいない」は正常。表の鮮度は本流の木で測る
        if name not in reads and not public:
            out.append(f'CODE_ENV_OK の {name} は、server の Go がもう読んでいません。'
                       '**表から外すこと**')
        elif name in delivered:
            out.append(f'CODE_ENV_OK の {name} は compose が値を入れています。'
                       '例外は要りません（表から外すこと）')
    for name, rels in sorted(reads.items()):
        live = sorted(r for r in rels if _go_pkg(r) in reach)
        if not live or name in delivered or name in ok:
            continue
        out.append(
            f'{name} を {live[0]}'
            + (f' ほか {len(live) - 1} 本' if len(live) > 1 else '')
            + ' が読みますが、どの compose もコンテナへ値を入れていません。'
            '**docker の運用では設定する手段がありません** —— 運用者が決める値なら'
            ' .env.example と compose に足し、内部用なら CODE_ENV_OK に理由を書く')
    return out


# ── env の雛形（テンプレート）の登録表 ─────────────────────────────────
#
# **repo にある env の雛形は、ここに載ったものだけ。** 載っていない雛形が
# 現れたら落とす。どの検査も受けない雛形は、書かれた時点から腐り始めるから。
#
# 実測 (2026-12-10): ルートの `.env.production.example` は **どの配備経路からも
# 参照されず**、どの検査も受けていなかった。26 名のうち、ルートの compose で
# `.env` から値が届かない名前が 5 件（DATABASE_URL・PGPASSWORD・NATS_URL・
# BACKUP_DIR・存在しない Redis の REDIS_PASSWORD）、**ADMIN_PASSWORD が無い**
# （このとおりに書くと api は起動するが管理者ログインは 503 のまま）、DSN の
# 利用者名・DB 名が compose の実物と違っていた。本番の雛形は
# `deploy/.env.prod.example`（`envfile_problems` が検査する）なので削除した。
#
# ★**表に載ることは検査済みを意味しない。** 未検査の雛形は「未検査」と書いて載せる。
#
# 値は「どう検査されているか」か「なぜ検査しないか」。
ENV_TEMPLATES: dict[str, str] = {
    '.env.example':
        'この検査の本体（compose の補間・素通し・Go が読む env と突き合わせる）',
    'deploy/.env.prod.example':
        'envfile_problems（env_file で 3 サービスへそのまま配られる）',
    'frontend/.env.local.example':
        'Next.js の npm run dev 用（NEXT_PUBLIC_*）。compose を通らない。未検査',
    'scripts/public-snapshot/overlay/.env.example':
        '公開版（Kizashi）の雛形。公開版の木で使う別物なので、この repo の compose とは'
        '突き合わせない（_PATH_SKIP と同じ理由）。未検査',
}
# ★ansible の `roles/edr_server/templates/env.j2` は 2026-12-10 にロールごと消した。
# 呼ぶ playbook が無く、17 名のうち compose が .env から読むのは 4 名だけで、
# ADMIN_PASSWORD が無く、存在しないイメージで migrate を呼び、存在しない
# /api/v1/health を待って必ず失敗するロールだった（台帳 P4-26）。

_ENV_TEMPLATE_NAME = re.compile(
    r'^\.?env(?:\.[\w-]+)*\.(?:example|sample|template|dist|tmpl|j2)$', re.I)


def env_templates(root: str = ROOT) -> set[str]:
    """repo にある env の雛形の相対パス。`_PATH_SKIP` は**当てない**（公開版の
    雛形も登録表に載せて、存在を数える）。"""
    out: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _WALK_SKIP]
        for fn in filenames:
            if _ENV_TEMPLATE_NAME.match(fn):
                out.add(os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, '/'))
    return out


# ── 公開版（Kizashi）の木かどうか ─────────────────────────────────────
#
# 公開版の切り出し（scripts/public-snapshot/make-snapshot.sh）は EXCLUDE.txt の
# ファイルを落とす。この検査が読む `deploy/.env.prod.example`・
# `docker-compose.prod.yml`・`deploy/scripts/server-setup.sh` はどれも落とされる
# （非公開の GHCR と商用の配備にしか使わない）。
#
# 実測 (2026-12-10): 切り出しの手順 1〜3 を手元で再現した木では、この検査は
# `deploy/.env.prod.example` が無いと言って**解析の前に落ちた**。#1883
# （2026-11-12）から、公開版では毎回こうなっていた。
#
# 判定は Go 側の exportedTree（server/internal/envcheck/compose_bind_test.go）と
# 同じ形: scripts/public-snapshot/ はディレクトリごと公開版から落とされるので、
#   EXCLUDE.txt が在る        本流
#   ディレクトリごと無い      公開版
#   ディレクトリだけ在る      判定できない（止まる。黙って緩めない）
PUBLIC_ONLY_ABSENT = (
    'deploy/.env.prod.example',
    'docker-compose.prod.yml',
    'deploy/scripts/server-setup.sh',
    'scripts/public-snapshot/overlay/.env.example',
)


# 公開版の木の下限。本流の下限は本流の実測で決めてあり、公開版（compose 8 本・
# overlay の docker-compose.yml）では走査が正しくても割る。
# 実測 (2026-12-10、切り出しの手順 1〜3 を再現した木): compose 8 本・触る名前 91・
# 参照 62・既定値なし 32・Go が読む名前 128・読み手 14・届くパッケージ 50。
# **本流の値を流用しないこと** —— 割ったら「走査が壊れています」で止まり、
# 公開版の中身は 1 件も見ないまま落ちる。
PUBLIC_FLOORS = {
    'COMPOSE_FILE_FLOOR': 6, 'TOUCHED_FLOOR': 65, 'REFS_FLOOR': 40,
    'NO_DEFAULT_FLOOR': 22, 'GO_READS_FLOOR': 95, 'GO_HELPERS_FLOOR': 10,
    'GO_REACH_FLOOR': 36,
}


def exported_tree(root: str = ROOT) -> bool:
    d = os.path.join(root, 'scripts', 'public-snapshot')
    if os.path.isfile(os.path.join(d, 'EXCLUDE.txt')):
        return False
    if not os.path.exists(d):
        return True
    raise SystemExit(f'{d} は在るのに EXCLUDE.txt がありません。**公開版かどうかを判定'
                     'できません** —— この状態で続けると、商用の配備の検査が黙って外れます')


def template_problems(found: set[str], table: dict[str, str] | None = None,
                      public: bool = False) -> list[str]:
    """登録表に無い雛形と、もう無い雛形の行を返す。公開版では、切り出しが
    落とす雛形（PUBLIC_ONLY_ABSENT）の行は「もう無い」に数えない。"""
    table = ENV_TEMPLATES if table is None else table
    out = []
    for rel in sorted(found - set(table)):
        out.append(
            f'{rel} は env の雛形ですが、ENV_TEMPLATES に載っていません。'
            '**どの検査も受けない雛形は、書いた時点から腐ります**（.env.production.example は'
            '参照されないまま、管理者パスワードの無い本番の雛形になっていた）—— '
            '既存の雛形に寄せるか、どう検査するか／なぜしないかを書いて載せる')
    for rel in sorted(set(table) - found):
        if public and rel in PUBLIC_ONLY_ABSENT:
            continue
        out.append(f'ENV_TEMPLATES の {rel} はもうありません。行を外してください')
    for rel, why in sorted(table.items()):
        if not why.strip():
            out.append(f'ENV_TEMPLATES の {rel} に理由がありません')
    return out


# ── サーバの .env を書くスクリプト（雛形の名前の形をしていないもの）────────
#
# `deploy/scripts/server-setup.sh` は heredoc で .env を書き、その場で
# ルートの compose（docker-compose.yml ＋ docker-compose.prod.yml）を起動する。
# **書く名前は全部その compose が使い、compose が既定値なしで要求する名前は
# 全部書いていること**を確かめる。
#
# 実測 (2026-12-10): 8 名のうち 4 名（EDR_DOMAIN・REDIS_PASSWORD・ADMIN_EMAIL・
# ADMIN_PASSWORD_HASH）を誰も読まず、**ADMIN_PASSWORD が無かった**。入力させた
# パスワードは SHA-256 にして読まれない名前に書かれ、api は「未設定」で起動して
# 管理者ログインは 503 のままだった。INGESTION_TLS_ENABLED も無く、取り込み口は
# 平文で動いていた（.env.example の既定は mTLS）。
SETUP_SCRIPT = 'deploy/scripts/server-setup.sh'
SETUP_COMPOSE = ('docker-compose.yml', 'docker-compose.prod.yml')
_SETUP_HEREDOC = re.compile(r'cat[ \t]*>[ \t]*"?\$INSTALL_DIR/\.env"?[ \t]*<<[ \t]*-?[\'"]?(\w+)[\'"]?\n(.*?)\n\1\n',
                            re.S)
_SETUP_LINE = re.compile(r'^([A-Z][A-Z0-9_]*)=', re.M)
SETUP_NAMES_FLOOR = 4        # 実測 2026-12-10: 7 名


def setup_env_names(text: str) -> list[str]:
    """スクリプトが `$INSTALL_DIR/.env` に書く名前（heredoc の中の `NAME=` 行）。
    heredoc の外の代入や、heredoc の中の注記行は数えない。"""
    out: list[str] = []
    for m in _SETUP_HEREDOC.finditer(text):
        out += _SETUP_LINE.findall(m.group(2))
    return out


def compose_required(text: str) -> set[str]:
    """compose が既定値なしで要求する名前（`${X}` と `${X:?…}`）。注記の行は除く。"""
    code = '\n'.join(ln for ln in text.splitlines() if not ln.lstrip().startswith('#'))
    req = {n for n, d in compose_refs(code).items() if d is None}
    req |= set(re.findall(r'\$\{([A-Z][A-Z0-9_]*):?\?', code))
    return req - INTERNAL


def setup_env_problems(names: list[str], touched: set[str], required: set[str],
                       rel: str = SETUP_SCRIPT) -> list[str]:
    out = []
    if not names:
        return [f'{rel} が .env に書く名前を 1 つも拾えません。**heredoc の走査が壊れています**'
                ' —— 書いても読まれない名前も、書き漏らした必須の名前も見逃します']
    for n in sorted(set(names) - touched):
        out.append(f'{rel} が .env に {n} を書きますが、起動する compose（{" ＋ ".join(SETUP_COMPOSE)}）'
                   'はこの名前を使いません。**書いても効きません** —— 消すか、compose に渡す場所を作る')
    for n in sorted(required - set(names)):
        out.append(f'{rel} が .env に {n} を書いていません。compose はこれを**既定値なしで要求します**'
                   '（未設定だと起動しないか、その機能が黙って死にます）')
    return out


# server-setup.sh がホストに置くファイル（certs/ など）は、起動する compose が
# bind mount で載せていなければ誰も読まない。
# 実測 (2026-12-10): スクリプトは certs/ に CA とサーバ証明書を作っていたが、
# ルートの compose は certs_data（名前付きボリューム）を使い、certs/ をどこにも
# 載せていなかった。**使われない CA の秘密鍵がホストに残るだけ**で、
# 端末が実際に検証する CA は別物だった。
_SETUP_WRITE_DIR = re.compile(r'\$INSTALL_DIR/([A-Za-z0-9_.-]+)/')
_BIND_SRC = re.compile(r'^\s*-\s*["\']?\.{1,2}/([A-Za-z0-9_.-]+)', re.M)


def setup_dir_problems(script: str, compose_texts: list[str],
                       rel: str = SETUP_SCRIPT) -> list[str]:
    """スクリプトが `$INSTALL_DIR/<dir>/` に書くのに、起動する compose の
    どれも `./<dir>` を載せていないものを返す。注記の行は見ない。"""
    code = '\n'.join(ln for ln in script.splitlines() if not ln.lstrip().startswith('#'))
    wrote = set(_SETUP_WRITE_DIR.findall(code))
    mounted: set[str] = set()
    for c in compose_texts:
        # 行頭が `-` の行しか拾わないので、`# - ./x` の注記は元から当たらない
        mounted |= set(_BIND_SRC.findall(c))
    return [f'{rel} が $INSTALL_DIR/{d}/ にファイルを置きますが、起動する compose '
            f'（{" ＋ ".join(SETUP_COMPOSE)}）は ./{d} をどのサービスにも載せません。'
            '**置いても誰も読みません**（鍵なら、使われない秘密鍵がホストに残るだけ）'
            for d in sorted(wrote - mounted)]


# server-setup.sh が取りに行く先。
# 実測 (2026-12-10): clone 先の github.com/edr-platform/edr-platform は存在せず
# （404）、compose は v1 の単体バイナリを `docker-compose-$(uname -s)-…` の名前で
# 取りに行っていた（v2 の配布物は小文字の linux なので 404）。どちらも
# set -e で、新しいホストでは**必ず**途中で止まっていた。
# 公開版の切り出し（make-snapshot.sh）はこの名前を公開リポジトリへ置き換える。
SETUP_REPO = 'kizashi-labs/kizashi'
_SETUP_GITHUB = re.compile(r'github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?=["\'\s/]|$)', re.M)
_COMPOSE_V1 = re.compile(r'(?:^|[\s;&|(])docker-compose(?![\w.-])', re.M)


def setup_fetch_problems(script: str, rel: str = SETUP_SCRIPT) -> list[str]:
    """clone 先がこのリポジトリか、compose を v1 の単体バイナリで呼んでいないか。
    注記の行は見ない。"""
    code = '\n'.join(ln for ln in script.splitlines() if not ln.lstrip().startswith('#'))
    out = []
    for slug in sorted(set(_SETUP_GITHUB.findall(code)) - {SETUP_REPO, 'docker/compose'}):
        out.append(f'{rel} が github.com/{slug} を参照しますが、このリポジトリは {SETUP_REPO} です。'
                   '**存在しない取得先では clone が 404 で止まります**')
    if _COMPOSE_V1.search(code):
        out.append(f'{rel} が docker-compose（v1 の単体バイナリ）を呼んでいます。get.docker.com は '
                   'v2 のプラグイン（docker compose）しか入れないので、**新しいホストでは見つかりません**')
    if 'docker/compose/releases' in code:
        out.append(f'{rel} が compose の単体バイナリを GitHub から取りに行っています。'
                   'v2 の配布物の名前は小文字の linux で、`uname -s` の Linux では 404 になります')
    if SETUP_REPO not in code:
        out.append(f'{rel} の clone 先に {SETUP_REPO} が見当たりません。**取得先の検査が空振りしています**')
    return out


def problems(refs: dict[str, str | None], declared: set[str],
             body: str = '', compose_text: str = '',
             *, touched: set[str] | None = None,
             declared_lines: dict[str, int] | None = None,
             other_files: dict[str, str] | None = None,
             consumed: set[str] | None = None,
             prod_text: str = '',
             prod_decl: dict[str, int] | None = None,
             go_reads: dict[str, set[str]] | None = None,
             go_unresolved: list[tuple[str, str]] | None = None,
             go_files: dict[str, str] | None = None,
             go_reach_set: set[str] | None = None,
             delivered: set[str] | None = None,
             templates: set[str] | None = None,
             public: bool = False,
             setup: tuple[list[str], set[str], set[str]] | None = None,
             setup_dirs: tuple[str, list[str]] | None = None,
             setup_fetch: str | None = None) -> list[str]:
    """未記載と二重定義の両方を返します。

    **入口を 1 つにしています。** 別関数にして main から 2 回呼ぶ形だと、
    片方の呼び出しを消す変異が selftest をすり抜けました（selftest は
    関数を直接呼ぶので、呼ばれなくなったことに気づけません）。
    """
    out = duplicate_problems(body) if body else []
    # 公開版では、読み手のコードが切り出しで落とされた名前（updater の 2 つ）の
    # 届け先は問わない。読まれている名前（EDR_SIGMA_DB_RULES）は公開版でも見る
    required = REQUIRED_IN
    if public and go_reads is not None:
        required = {k: v for k, v in REQUIRED_IN.items() if k in go_reads}
    out += placement_problems(compose_text, required) if compose_text else []
    for name, default in sorted(refs.items()):
        if name in declared or name in INTERNAL:
            continue
        if default not in (None, ''):
            continue  # 既定値があるので未設定でも動く
        out.append(
            f'docker-compose.yml が ${{{name}}} を参照していますが、'
            '.env.example に行がありません。**既定値も無いので、未設定だと'
            'その機能は黙って死にます** —— 書く場所が示されていないと、'
            '存在を知る手段がありません')
    # **逆向きと、本体以外の compose も同じ入口から返します。** 別関数に
    # して main から呼ぶ形は、呼び出しを消す変異が selftest をすり抜ける
    # （selftest は関数を直接呼ぶので、呼ばれなくなったことに気づけない）。
    if declared_lines is not None and touched is not None:
        out += unused_problems(declared_lines, touched, consumed)
    if other_files is not None:
        out += other_compose_problems(other_files, declared)
        out += empty_block_problems(other_files)
    if prod_text and prod_decl is not None:
        out += envfile_problems(prod_text, prod_decl)
    # 3 つ目の向き（Go が読む env → compose）。表駆動の読み方を名前に直してから測る。
    if go_reads is not None:
        out += resolve_indirect(go_reads, go_unresolved or [], go_files or {})
        out += code_env_problems(go_reads, go_reach_set or set(), delivered or set(),
                                 public=public)
    if templates is not None:
        out += template_problems(templates, public=public)
    if setup is not None:
        out += setup_env_problems(*setup)
    if setup_dirs is not None:
        out += setup_dir_problems(*setup_dirs)
    if setup_fetch is not None:
        out += setup_fetch_problems(setup_fetch)
    return out


def selftest() -> list[str]:
    """`problems` が判定できることを、合成した入力で確かめます。

    **下限だけでは判定を守れません。** 「既定値があるものは落とさない」
    という枝を無効化する変異は、下限（別経路で数えている）をすり抜けて
    しまいました。ここで**判定そのものに合成入力を通します。**

    実測 (2026-09-24): この自己検査が無いと、枝を `if True:` に変えた
    だけでどんな抜けも 0 件になり、変異が生き残りました。
    """
    bad = []
    # 既定値なし・未記載 → 落ちること
    if len(problems({'ZZ_NO_DEFAULT': None}, set())) != 1:
        bad.append('既定値の無い未記載を検出できていません')
    # 既定値あり・未記載 → 落ちないこと（ここまで求めると表が形骸化する）
    if problems({'ZZ_WITH_DEFAULT': '3001'}, set()):
        bad.append('既定値があるものまで落としています')
    # 既定値なし・記載あり → 落ちないこと
    if problems({'ZZ_DECLARED': None}, {'ZZ_DECLARED'}):
        bad.append('記載済みのものを落としています')
    # 内部変数 → 落ちないこと
    if problems({'COMPOSE_PROJECT_NAME': None}, set()):
        bad.append('INTERNAL の除外が効いていません')

    # **重複の判定も、合成入力で確かめます。**
    # main() 側で `found = []` に潰す変異が、下限も判定も素通りしました。
    if len(duplicate_problems('A=1' + chr(10) + 'A=2')) != 1:
        bad.append('二重定義を検出できていません')
    if len(problems({}, set(), 'A=1' + chr(10) + 'A=2')) != 1:
        bad.append('problems が本文の二重定義を返していません')
    if duplicate_problems('A=1' + chr(10) + 'B=2'):
        bad.append('重複でないものを重複と判定しています')
    # 本文中の言及は宣言に数えない（実測でここを踏みました）
    if _DECL.findall('# ZZ_MENTIONED=0 は説明文です'):
        bad.append('コメント本文の言及を宣言に数えています')
    if not _DECL_COMMENTED.findall('# ZZ_OPTIONAL='):
        bad.append('コメントアウトされた設定を宣言に数えていません')

    # **届け先の判定も合成入力で確かめます。**
    two = ('services:' + chr(10) + '  api:' + chr(10) + '    environment:' + chr(10)
           + '      FOO: x' + chr(10) + '  updater:' + chr(10) + '    environment:' + chr(10)
           + '      BAR: y' + chr(10) + 'volumes:' + chr(10) + '  BAZ: z' + chr(10))
    if placement_problems(two, {'FOO': ('api',), 'BAR': ('updater',)}):
        bad.append('正しく渡っている変数を「渡っていない」と判定しています')
    if len(placement_problems(two, {'BAR': ('api',)})) != 1:
        bad.append('別のサービスに渡っている変数を見逃しています')
    if not problems({}, set(), '', 'services:' + chr(10) + '  api:' + chr(10)):
        bad.append('problems が届け先の問題を返していません')
    if len(placement_problems(two, {'BAZ': ('updater',)})) != 1:
        bad.append('services: の外（volumes: など）をサービスの本文に含めています')

    # ── 逆向き（.env.example に在るが compose が触らない）──────────────
    if len(unused_problems({'ZZ_DEAD': 7}, set())) != 1:
        bad.append('どの compose も触らない欄を検出できていません')
    if unused_problems({'ZZ_LIVE': 7}, {'ZZ_LIVE'}):
        bad.append('compose が触っている欄を「届かない」と判定しています')
    if unused_problems({'COMPOSE_PROJECT_NAME': 7}, set()):
        bad.append('逆向きで INTERNAL の除外が効いていません')
    if not problems({}, set(), '', '', touched=set(), declared_lines={'ZZ_DEAD': 7}):
        bad.append('problems が逆向きの問題を返していません')
    if unused_problems({'ZZ_CODE': 7}, set(), {'ZZ_CODE'}):
        bad.append('コードが読む欄を「届かない」と落としています')
    if problems({}, set(), '', '', touched=set(), declared_lines={'ZZ_CODE': 7},
                consumed={'ZZ_CODE'}):
        bad.append('problems が consumed を unused_problems へ渡していません')
    if _GETENV.findall('os.Getenv("ZZ_G")') != ['ZZ_G']:
        bad.append('os.Getenv の走査が効いていません')
    if _GETENV.findall('os.LookupEnv("ZZ_L")') != ['ZZ_L']:
        bad.append('os.LookupEnv の走査が効いていません')

    # ── 注記（落とさないが見せる）────────────────────────────────────
    if compose_ignores({'ZZ_C': 7}, set(), {'ZZ_C'}) == []:
        bad.append('docker では届かない欄を注記に出していません')
    if compose_ignores({'ZZ_T': 7}, {'ZZ_T'}, {'ZZ_T'}):
        bad.append('compose が渡している欄まで注記に出しています')
    if compose_ignores({'ZZ_D': 7}, set(), set()):
        bad.append('誰も読まない欄を注記（落とさない側）に入れています')

    # ── 3 つの書き方を全部数えているか ────────────────────────────────
    if compose_touches({'f': '      - ZZ_PASS' + chr(10)}) != {'ZZ_PASS'}:
        bad.append('`- VAR` の素通しを数えていません（実測で踏んだ形）')
    if compose_touches({'f': '      ZZ_DEST: /fixed' + chr(10)}):
        bad.append('宛先キー（`VAR: 値` の左側）を数えています —— '
                   '固定値はむしろ .env の値が無視される証拠です')
    if compose_touches({'f': '      ZZ_DEST: ${ZZ_SRC:-x}' + chr(10)}) != {'ZZ_SRC'}:
        bad.append('別名から来る形で、宛先ではなく出どころを数えていません')
    if compose_touches({'f': 'a: $$ZZ_ESC' + chr(10)}):
        bad.append('$$VAR（compose のエスケープ）を .env の補間と数えています')
    if compose_touches({'f': 'a: $ZZ_PLAIN' + chr(10)}) != {'ZZ_PLAIN'}:
        bad.append('括弧なしの $VAR を数えていません')
    if 'ZZ_IN' not in compose_touches({'f': 'a: ${ZZ_OUT:-${ZZ_IN}}' + chr(10)}):
        bad.append('`${A:-${B}}` の入れ子の内側を数えていません（実測で踏んだ形）')

    # ── 本体以外の compose ────────────────────────────────────────────
    if len(other_compose_problems({'deploy/x/docker-compose.yml': 'a: ${ZZ_X}'}, set())) != 1:
        bad.append('本体以外の compose の未記載を検出できていません')
    if other_compose_problems({'docker-compose.yml': 'a: ${ZZ_X}'}, set()):
        bad.append('本体を二重に数えています（problems が見ます）')
    if other_compose_problems({'deploy/x/docker-compose.yml': 'a: ${ZZ_X:-1}'}, set()):
        bad.append('既定値があるものまで落としています（本体以外）')
    if len(other_compose_problems({'deploy/x/docker-compose.yml': '      - ZZ_P' + chr(10)}, set())) != 1:
        bad.append('素通し（既定値を持てない）の未記載を見逃しています')
    if not problems({}, set(), '', '', other_files={'deploy/x/docker-compose.yml': 'a: ${ZZ_X}'}):
        bad.append('problems が本体以外の compose の問題を返していません')

    # ── 宣言の行番号（コメントアウトは数えない）────────────────────────
    if declared_with_lines('# ZZ_OPT=' + chr(10) + 'ZZ_REAL=1' + chr(10)) != {'ZZ_REAL': 2}:
        bad.append('declared_with_lines がコメントアウトを宣言に数えています')
    # ── env_file（prod だけが持つ経路）──────────────────────────────
    _prod = (
        '  zz:' + chr(10) +
        '    env_file:' + chr(10) +
        '      - .env.prod' + chr(10) +
        '    environment:' + chr(10) +
        '      ZZ_OVER: ${ZZ_SRC-/x}' + chr(10) +
        '  zz2:' + chr(10) +
        '    environment:' + chr(10) +
        '      ZZ_PLAINSVC: 1' + chr(10)
    )
    if set(envfile_services(_prod)) != {'zz'}:
        bad.append('env_file を持つ service の拾い方が違います —— '
                   'env_file の無い service まで数えると、prod に無い'
                   '上書きを報告します')
    if envfile_services(_prod)['zz'] != {'ZZ_OVER': '${ZZ_SRC-/x}'}:
        bad.append('env_file を持つ service の environment: を読めていません')
    if not envfile_services('  zz:' + chr(10) + '    env_file:' + chr(10)
                            + '      - .env.prod' + chr(10)) == {'zz': {}}:
        bad.append('environment: を持たない service を落としています —— '
                   '`env_file:` だけの service は正常な状態です')
    if len(envfile_problems(_prod, {'ZZ_OVER': 5})) != 1:
        bad.append('env_file の値が environment: に上書きされる宣言を'
                   '検出できていません（実測で 2 件あった形）')
    if envfile_problems(_prod, {'ZZ_SRC': 5}):
        bad.append('出どころ（${...} の中身）を宣言済みとして落としています')
    if envfile_problems(_prod, {'ZZ_PLAINSVC': 5}):
        bad.append('env_file を持たない service の environment: で落としています')
    if envfile_problems(_prod, {}):
        bad.append('宣言が無いのに落としています')
    # 空での上書きは、他の env_file のサービスが受け取るなら「渡さない」宣言。
    _withhold = (
        '  zz:' + chr(10) + '    env_file:' + chr(10) + '      - .env.prod' + chr(10) +
        '  zz3:' + chr(10) + '    env_file:' + chr(10) + '      - .env.prod' + chr(10) +
        '    environment:' + chr(10) + '      ZZ_SECRET: ""' + chr(10))
    if envfile_problems(_withhold, {'ZZ_SECRET': 5}):
        bad.append('空での上書き（そのサービスには渡さない）を、値が捨てられると'
                   '誤って報告しています —— 他のサービスには届いています')
    # 誰も受け取らないなら、空での上書きでも捨てられている。
    _nobody = (
        '  zz3:' + chr(10) + '    env_file:' + chr(10) + '      - .env.prod' + chr(10) +
        '    environment:' + chr(10) + '      ZZ_SECRET: ""' + chr(10))
    if len(envfile_problems(_nobody, {'ZZ_SECRET': 5})) != 1:
        bad.append('空での上書きを無条件に通しています —— 他に受け取るサービスが'
                   '無ければ、書いた値はどこにも届きません')
    if not problems({}, set(), '', '', prod_text=_prod, prod_decl={'ZZ_OVER': 5}):
        bad.append('problems が env_file 側の問題を返していません')
    if len(envfile_problems('', dict.fromkeys(ENVFILE_MUST_NOT_DECLARE, 9))) \
            != len(ENVFILE_MUST_NOT_DECLARE):
        bad.append('「空でなければ壊れる」名前の宣言を検出できていません')

    # ── 中身が注記だけのブロック ────────────────────────────────────
    _empty = ('  zz:' + chr(10) + '    environment:' + chr(10)
              + '      # 置かないこと' + chr(10) + '    networks:' + chr(10)
              + '      - internal' + chr(10))
    if len(empty_block_problems({'f.yml': _empty})) != 1:
        bad.append('注記だけの `environment:` を検出できていません —— '
                   'compose は must be a mapping でファイルごと断ります')
    if empty_block_problems({'f.yml': '  zz:' + chr(10) + '    environment:'
                             + chr(10) + '      ZZ_A: 1' + chr(10)}):
        bad.append('中身のあるブロックを落としています')
    if empty_block_problems({'f.yml': '  zz:' + chr(10) + '    image: x' + chr(10)}):
        bad.append('ブロックでないキーを落としています')
    if not problems({}, set(), '', '', other_files={'f.yml': _empty}):
        bad.append('problems が注記だけのブロックを返していません')

    # ── 雛形の登録表 ────────────────────────────────────────────
    for fn, want in (('.env.example', True), ('.env.production.example', True),
                     ('env.j2', True), ('.env.local.sample', True),
                     ('docker-compose.yml', False), ('environment.md', False),
                     ('.env', False)):
        if bool(_ENV_TEMPLATE_NAME.match(fn)) != want:
            bad.append(f'雛形の名前の判定が {fn} で逆です（雛形なら {want}）')
    if not template_problems({'a/.env.zz.example'}, {}):
        bad.append('登録表に無い雛形を落としていません')
    if not template_problems(set(), {'a/.env.zz.example': '理由'}):
        bad.append('もう無い雛形の行を落としていません')
    if not template_problems({'a/.env.zz.example'}, {'a/.env.zz.example': ' '}):
        bad.append('理由の無い登録を落としていません')
    if template_problems({'a/.env.zz.example'}, {'a/.env.zz.example': '理由'}):
        bad.append('登録済みの雛形を落としています')
    if not any('.env.zz-unlisted.example' in p for p in problems(
            {}, set(), templates={'.env.zz-unlisted.example'} | set(ENV_TEMPLATES))):
        bad.append('problems が雛形の登録漏れを返していません')

    # ── サーバの .env を書くスクリプト ───────────────────────────────
    nl = chr(10)
    _sh = nl.join([
        'ZZ_OUTSIDE=1',
        'cat > "$INSTALL_DIR/.env" <<EOF',
        '# ZZ_COMMENT=1',
        'ZZ_USED=${ZZ_USED}',
        'ZZ_DEAD=x',
        'EOF',
        'cat > /tmp/other <<EOF',
        'ZZ_OTHER=1',
        'EOF',
        ''])
    got = setup_env_names(_sh)
    if got != ['ZZ_USED', 'ZZ_DEAD']:
        bad.append(f'server-setup の .env の名前の抜き出しが違います: {got}')
    _cmp = '    environment:' + nl + '      A: ${ZZ_REQ}' + nl + '      B: ${ZZ_OPT:-x}' + nl \
        + '      C: ${ZZ_MUST:?set it}' + nl + '      # D: ${ZZ_NOTE}' + nl
    if compose_required(_cmp) != {'ZZ_REQ', 'ZZ_MUST'}:
        bad.append(f'compose の必須の名前の判定が違います: {sorted(compose_required(_cmp))}')
    sp = setup_env_problems(['ZZ_USED', 'ZZ_DEAD'], {'ZZ_USED', 'ZZ_REQ'}, {'ZZ_REQ'})
    if not any('ZZ_DEAD' in p for p in sp):
        bad.append('server-setup が書く読まれない名前を落としていません')
    if not any('ZZ_REQ' in p for p in sp):
        bad.append('server-setup が書き漏らした必須の名前を落としていません')
    if setup_env_problems(['ZZ_REQ'], {'ZZ_REQ'}, {'ZZ_REQ'}):
        bad.append('揃っている server-setup を落としています')
    if not setup_env_problems([], set(), set()):
        bad.append('名前を 1 つも拾えない server-setup を通しています')
    if not any('ZZ_DEAD' in p for p in problems(
            {}, set(), setup=(['ZZ_DEAD'], set(), set()))):
        bad.append('problems が server-setup の問題を返していません')
    _sh2 = nl.join(['# mkdir -p "$INSTALL_DIR/zznote/"',
                    'openssl genrsa -out "$INSTALL_DIR/zzdead/ca.key" 4096',
                    'cp x "$INSTALL_DIR/zzused/a"', ''])
    _c2 = nl.join(['    volumes:', '      - ./zzused:/x:ro', '      # - ./zzdead:/y', ''])
    dp = setup_dir_problems(_sh2, [_c2])
    if len(dp) != 1 or 'zzdead' not in dp[0]:
        bad.append(f'server-setup が置く誰も読まないディレクトリの判定が違います: {dp}')
    if setup_dir_problems(_sh2, [_c2 + '      - "../zzdead:/y"' + nl]):
        bad.append('compose が載せているディレクトリを server-setup の問題にしています')
    if not any('zzdead' in p for p in problems({}, set(), setup_dirs=(_sh2, [_c2]))):
        bad.append('problems が server-setup のディレクトリの問題を返していません')
    _ok = nl.join(['# git clone https://github.com/zz-old/gone.git',
                   'URL="${URL:-https://github.com/' + SETUP_REPO + '.git}"',
                   'docker compose -f docker-compose.yml up -d', ''])
    if setup_fetch_problems(_ok):
        bad.append(f'揃っている server-setup の取得先を落としています: {setup_fetch_problems(_ok)}')
    _ng = nl.join(['git clone https://github.com/zz-old/gone.git /opt/x',
                   'curl -o /usr/local/bin/x "https://github.com/docker/compose/releases/latest/download/x"',
                   'docker-compose -f docker-compose.yml up -d', ''])
    ng = setup_fetch_problems(_ng)
    for want in ('zz-old/gone', 'v1 の単体バイナリ', '小文字の linux', '空振り'):
        if not any(want in p for p in ng):
            bad.append(f'server-setup の取得先の検査が「{want}」を落としていません: {ng}')
    if not any('zz-old/gone' in p for p in problems({}, set(), setup_fetch=_ng)):
        bad.append('problems が server-setup の取得先の問題を返していません')

    # ── 公開版の木の判定 ─────────────────────────────────────────
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        if not exported_tree(d):
            bad.append('scripts/public-snapshot/ の無い木を本流と判定しています')
        os.makedirs(os.path.join(d, 'scripts', 'public-snapshot'))
        try:
            exported_tree(d)
            bad.append('EXCLUDE.txt の無い scripts/public-snapshot/ を判定できたことにしています')
        except SystemExit:
            pass
        open(os.path.join(d, 'scripts', 'public-snapshot', 'EXCLUDE.txt'), 'w').close()
        if exported_tree(d):
            bad.append('EXCLUDE.txt の在る木を公開版と判定しています')
    _tbl = {'.env.example': 'x', 'deploy/.env.prod.example': 'y', 'zz/.env.gone.example': 'z'}
    tp_pub = template_problems({'.env.example'}, _tbl, public=True)
    if any('deploy/.env.prod.example' in p for p in tp_pub):
        bad.append('公開版で、切り出しが落とす雛形の行を「もう無い」にしています')
    if not any('zz/.env.gone.example' in p for p in tp_pub):
        bad.append('公開版でも、本当に無くなった雛形の行は落とすべきです')
    if not any('deploy/.env.prod.example' in p for p in template_problems({'.env.example'}, _tbl)):
        bad.append('本流で、無くなった deploy/.env.prod.example の行を通しています')
    for k in ('COMPOSE_FILE_FLOOR', 'TOUCHED_FLOOR', 'NO_DEFAULT_FLOOR', 'GO_READS_FLOOR',
              'GO_HELPERS_FLOOR', 'GO_REACH_FLOOR'):
        if not 0 < PUBLIC_FLOORS[k] <= globals()[k]:
            bad.append(f'公開版の下限 {k}={PUBLIC_FLOORS[k]} が本流の値以下の正の数ではありません')

    # ── 3 つ目の向き: Go が読む env（読み方の形を 1 つずつ）────────────
    bad += _selftest_go()
    return bad


def _selftest_go() -> list[str]:
    """Go の読み方の形ごとに、合成したパッケージで拾えることを確かめる。

    **形を 1 つ落とすと、その形で読まれる名前が丸ごと消える。** 下限は
    件数が少し減るだけでは鳴らないので、形ごとに合成入力を通す。
    """
    bad = []
    nl = chr(10)
    q = chr(34)

    def go(*lines: str) -> str:
        return go_strip_comments(nl.join(lines) + nl)
    srv = 'github.com/edr-platform/server'
    files = {
        'server/cmd/zz/main.go': go(
            'package main',
            'import (',
            f'  {q}os{q}',
            f'  cfg {q}{srv}/internal/zzcfg{q}',
            f'  {q}{srv}/internal/zzgeo{q}',
            ')',
            'const zzConst = "ZZ_CONST"',
            'var zzPkgLevel = os.Getenv("ZZ_PKGLEVEL")',
            'func getEnv(key, def string) string {',
            '  if v := os.Getenv(key); v != "" { return v }',
            '  return def',
            '}',
            'func getEnvInt(key string, def int) int { return len(getEnv(key, "")) + def }',
            'type row struct{ envVar string }',
            'var rows = []row{{"ZZ_TABLE"}}',
            'func main() {',
            '  _ = os.Getenv("ZZ_LITERAL")',
            '  _, _ = os.LookupEnv("ZZ_LOOKUP")',
            '  _ = os.Getenv(zzConst)',
            '  _ = getEnv("ZZ_HELPER", "x")',
            '  _ = getEnvInt("ZZ_HELPER2", 1)',
            '  _, _ = cfg.Bool("ZZ_QUALIFIED", false)',
            '  _ = os.Getenv(cfg.EnvName)',
            '  // _ = os.Getenv("ZZ_COMMENT")',
            '  /* os.Getenv("ZZ_BLOCKCOMMENT") */',
            '  _ = zzgeo.Load()',
            '  for _, r := range rows { _ = getEnv(r.envVar, "") }',
            '}'),
        'server/internal/zzcfg/cfg.go': go(
            'package zzcfg',
            f'import {q}os{q}',
            'const EnvName = "ZZ_PKGCONST"',
            'func Bool(name string, def bool) (bool, error) {',
            '  return os.Getenv(name) == "1", nil',
            '}'),
        'server/internal/zzgeo/geo.go': go(
            'package zzgeo',
            f'import {q}os{q}',
            'const envProvider = "ZZ_FVALUE"',
            'func Load() int { return fromEnv(os.Getenv) }',
            'func fromEnv(getenv func(string) string) int { return len(getenv(envProvider)) }'),
        # どこからも import されない。到達しないので数えない
        'server/internal/zzorphan/o.go': go(
            'package zzorphan',
            f'import {q}os{q}',
            'func X() string { return os.Getenv("ZZ_ORPHAN") }'),
    }
    reads, unresolved, n_helpers = go_env_reads(files)
    want = {
        'ZZ_LITERAL': 'os.Getenv の直書き',
        'ZZ_LOOKUP': 'os.LookupEnv',
        'ZZ_CONST': '同じパッケージの定数',
        'ZZ_PKGCONST': '別パッケージの定数（pkg.Const）',
        'ZZ_PKGLEVEL': 'パッケージ水準の var 初期化',
        'ZZ_HELPER': 'ヘルパ経由（getEnv）',
        'ZZ_HELPER2': 'ヘルパのヘルパ（getEnvInt → getEnv → os.Getenv）',
        'ZZ_QUALIFIED': '別パッケージのヘルパ（cfg.Bool）',
        'ZZ_FVALUE': '関数値として渡した os.Getenv（fromEnv(os.Getenv)）',
        'ZZ_ORPHAN': '到達しないパッケージ（読みとしては拾う。到達で外す）',
    }
    for name, form in want.items():
        if name not in reads:
            bad.append(f'Go の読み方「{form}」を拾えていません（{name}）')
    for name in ('ZZ_COMMENT', 'ZZ_BLOCKCOMMENT'):
        if name in reads:
            bad.append(f'コメントの中の os.Getenv を読みに数えています（{name}）')
    if 'ZZ_TABLE' in reads:
        bad.append('表駆動の読み方を、表を見ずに解決したことになっています')
    if ('server/cmd/zz/main.go', 'r.envVar') not in unresolved:
        bad.append('解決できない読み方（r.envVar）を黙って捨てています')
    if any(e in ('key', 'name', 'getenv') for _, e in unresolved):
        bad.append('ヘルパ本体の引数の素通しを「解決できない」と数えています')
    if n_helpers < 4:   # getEnv / getEnvInt / Bool / fromEnv の getenv
        bad.append(f'読み手のヘルパを {n_helpers} 個しか見つけていません（4 個あるはず）')
    reach = go_reach(files, ('server/cmd/zz',))
    if reach != {'server/cmd/zz', 'server/internal/zzcfg', 'server/internal/zzgeo'}:
        bad.append(f'到達の計算が違います: {sorted(reach)}')

    # 表駆動は表で名前に直す。表に無ければ落とす。表の古い行も落とす
    r2 = {k: set(v) for k, v in reads.items()}
    tbl = {('server/cmd/zz/main.go', 'r.envVar'): ('ZZ_TABLE',)}
    if resolve_indirect(r2, unresolved, files, tbl) or 'ZZ_TABLE' not in r2:
        bad.append('GO_ENV_INDIRECT で表駆動の読み方を名前に直せていません')
    if len(resolve_indirect(dict(reads), unresolved, files, {})) != 1:
        bad.append('表に無い解決できない読み方を落としていません')
    if not resolve_indirect(dict(reads), [], files, tbl):
        bad.append('GO_ENV_INDIRECT の古い行（もう現れない読み方）を落としていません')
    if not resolve_indirect(dict(reads), unresolved, files,
                            {('server/cmd/zz/main.go', 'r.envVar'): ('ZZ_NOT_THERE',)}):
        bad.append('GO_ENV_INDIRECT の名前がファイルに無いのに通しています')

    # 判定: 届かない名前を落とす。届く・例外・到達しないは落とさない
    if len(code_env_problems({'ZZ_A': {'server/cmd/zz/main.go'}}, reach, set(), {})) != 1:
        bad.append('compose が値を入れない名前を検出できていません')
    if code_env_problems({'ZZ_A': {'server/cmd/zz/main.go'}}, reach, {'ZZ_A'}, {}):
        bad.append('compose が値を入れている名前を落としています')
    if code_env_problems({'ZZ_A': {'server/cmd/zz/main.go'}}, reach, set(), {'ZZ_A': '理由'}):
        bad.append('CODE_ENV_OK の名前を落としています')
    if code_env_problems({'ZZ_A': {'server/internal/zzorphan/o.go'}}, reach, set(), {}):
        bad.append('4 サービスから届かないパッケージの読みを落としています')
    if not code_env_problems({}, reach, set(), {'ZZ_GONE': '理由'}):
        bad.append('もう読まれない名前を CODE_ENV_OK に残せてしまいます')
    if not code_env_problems({'ZZ_A': {'x'}}, reach, {'ZZ_A'}, {'ZZ_A': '理由'}):
        bad.append('compose が値を入れる名前を CODE_ENV_OK に残せてしまいます')
    if code_env_problems({}, reach, set(), {'ZZ_GONE': '理由'}, public=True):
        bad.append('公開版で、切り出しが落とした読み手の CODE_ENV_OK を「もう読んでいない」にしています')
    _two = 'services:' + chr(10) + '  api:' + chr(10) + '    environment:' + chr(10) + '      X: 1' + chr(10)
    if problems({}, set(), '', _two, go_reads={}, public=True) and \
            any('updater' in p for p in problems({}, set(), '', _two, go_reads={}, public=True)):
        bad.append('公開版で、読み手の無い名前の届け先（updater）を問うています')
    if not any('updater' in p for p in problems({}, set(), '', _two, go_reads={})):
        bad.append('本流で、updater の届け先の欠落を見逃しています')
    if not any('EDR_SIGMA_DB_RULES' in p for p in problems(
            {}, set(), '', _two, go_reads={'EDR_SIGMA_DB_RULES': {'x'}}, public=True)):
        bad.append('公開版でも、読まれている EDR_SIGMA_DB_RULES の届け先は見るべきです')
    if not code_env_problems({'ZZ_A': {'x'}}, reach, set(), {'ZZ_A': ' '}):
        bad.append('理由の無い CODE_ENV_OK を通しています')
    # ★**名前で照合する。** 「何か返る」だけを見ると、GO_ENV_INDIRECT の行が
    # 合成入力に現れないという別の指摘で満たされ、判定を呼ばない変異が生き残った
    # （2026-12-09 実測）。
    if not any('ZZ_A' in p for p in problems(
            {}, set(), go_reads={'ZZ_A': {'server/cmd/zz/main.go'}},
            go_unresolved=[], go_files={}, go_reach_set=reach, delivered=set())):
        bad.append('problems が 3 つ目の向きの問題を返していません')
    if not any('r.envVar' in p for p in problems(
            {}, set(), go_reads={}, go_unresolved=[('server/cmd/zz/main.go', 'r.envVar')],
            go_files=files, go_reach_set=reach, delivered=set())):
        bad.append('problems が解決できない読み方を返していません')

    # compose の「値が入る」は environment: の宛先キーと素通しだけ（固定値でも入る）。
    # 補間の名前・ports: の名前・environment: の外のキーは数えない（Codex P2、#2359）
    dl = compose_delivers({'f': nl.join([
        'x-env: &zz-env',
        '  ZZ_ANCHOR: 1',
        'x-other: &zz-other',
        '  ZZ_UNMERGED: 1',
        'services:',
        '  a:',
        '    image: x:${ZZ_IMG:-1}',
        '    environment:',
        '      <<: *zz-env',
        '      ZZ_FIXED: /x',
        '      ZZ_DST: ${ZZ_SRC:-}',
        '    ports:',
        '      - "${ZZ_PORT:-1}:1"',
        '    labels:',
        '      ZZ_LABEL: 1',
        '  b:',
        '    environment:',
        '      - ZZ_LIST=1',
        '      - ZZ_PASS',
        ''])})
    want, deny = {'ZZ_FIXED', 'ZZ_LIST', 'ZZ_PASS', 'ZZ_DST', 'ZZ_ANCHOR'}, \
        {'ZZ_SRC', 'ZZ_PORT', 'ZZ_IMG', 'ZZ_LABEL', 'ZZ_UNMERGED'}
    if not want <= dl:
        bad.append(f'compose の environment: を「値が入る」に数えていません: {sorted(want - dl)}')
    if dl & deny:
        bad.append(f'compose の environment: 以外を「値が入る」に数えています: {sorted(dl & deny)}')
    return bad


def main() -> int:
    # **判定そのものを先に確かめます。** 下限では守れませんでした
    # （枝を骨抜きにする変異が、別経路で数えている下限をすり抜けた）。
    if broken := selftest():
        print('検査自身が壊れています:')
        for b in broken:
            print(f'  - {b}')
        return 1

    with open(COMPOSE, encoding='utf-8') as fh:
        compose_text = fh.read()
        refs = compose_refs(compose_text)
    with open(EXAMPLE, encoding='utf-8') as fh:
        body = fh.read()
        declared = set(_DECL.findall(body)) | set(_DECL_COMMENTED.findall(body))
    files = compose_files()
    touched = compose_touches(files)
    decl_lines = declared_with_lines(body)
    consumed = consumed_in_code()
    with open(PROD_COMPOSE, encoding='utf-8') as fh:
        prod_text = fh.read()
    public = exported_tree()
    # 判定と中身を突き合わせる。公開版と判定したのに、切り出しが落とすはずの
    # ファイルが在るなら、判定が壊れている（商用の配備の検査が黙って外れる）。
    if public and (left := [f for f in PUBLIC_ONLY_ABSENT if os.path.exists(os.path.join(ROOT, f))]):
        print(f'公開版の木と判定しましたが、公開版には無いはずの {", ".join(left)} が在ります。'
              '**判定が壊れています** —— このまま続けると env_file と server-setup.sh の検査が黙って外れます')
        return 1
    floor = (lambda n: PUBLIC_FLOORS[n]) if public else (lambda n: globals()[n])
    if public:
        # 公開版には商用の配備の雛形が無い。env_file の検査は商用の経路なので外す
        prod_decl: dict[str, int] | None = None
    else:
        with open(PROD_EXAMPLE, encoding='utf-8') as fh:
            prod_decl = declared_with_lines(fh.read())

    # **走査範囲が壊れていないことを確かめます。** 1 本しか見つからなければ、
    # それは「問題なし」ではなく「9 本を見ていない」です。
    if len(files) < floor('COMPOSE_FILE_FLOOR'):
        print(f'compose が {len(files)} 本しか見つかりません'
              f'（下限 {floor('COMPOSE_FILE_FLOOR')}、実測 2026-11-11 時点で 10 本）。'
              '**走査範囲が壊れています** —— この状態では他の compose の'
              '抜けを検出できません')
        return 1
    if len(touched) < floor('TOUCHED_FLOOR'):
        print(f'compose が触る名前が {len(touched)} 件しかありません'
              f'（下限 {floor('TOUCHED_FLOOR')}、実測 272 件）。**3 つの書き方の'
              'どれかを落としています** —— この状態では生きている欄を'
              '「届かない」と誤判定します')
        return 1

    # **env_file の走査が壊れていないことを確かめます。** 0 本なら
    # それは「問題なし」ではなく「prod の経路を見ていない」です。
    n_envfile = len(envfile_services(prod_text))
    if prod_decl is not None and n_envfile < PROD_ENVFILE_FLOOR:
        print(f'deploy/docker-compose.prod.yml の `env_file:` が'
              f'{n_envfile} 本しか見つかりません（下限 '
              f'{PROD_ENVFILE_FLOOR}、実測 2026-11-22 時点で api / '
              'detection の 2 本。ingestion は持たない）。**走査が壊れています**'
              ' —— この状態では効かない宣言を検出できません')
        return 1
    if prod_decl is not None and len(prod_decl) < PROD_DECL_FLOOR:
        print(f'deploy/.env.prod.example の宣言が {len(prod_decl)} 件'
              f'しかありません（下限 {PROD_DECL_FLOOR}、実測 51 件）。'
              '**走査が壊れています**')
        return 1

    # **ENVFILE_MUST_NOT_DECLARE の名前は、repo のどこかに在ること。**
    for name, why in sorted(ENVFILE_MUST_NOT_DECLARE.items()):
        if not why.strip():
            print(f'ENVFILE_MUST_NOT_DECLARE の {name} に理由がありません')
            return 1
        if not _appears_in_repo(name):
            print(f'ENVFILE_MUST_NOT_DECLARE の {name} は repo の'
                  'どこにも現れません')
            return 1

    # **囮が生きていることを確かめます。** 消費者の走査が広がりすぎると、
    # 死んだ欄を黙って飲み込みます（例外表と違い、こちらは無言で効く）。
    for name in _CANARY_DEAD:
        if name in consumed or name in touched:
            print(f'囮の {name} が「読まれている」と出ました。'
                  '**消費者の走査が広がりすぎています** —— この状態では'
                  '死んだ欄を黙って見逃します（.github/ を混ぜていないか）')
            return 1

    # **例外表の名前は、repo のどこかに在ること。** 現れない名前を例外に
    # すると、死んだ欄を永久に隠せます（逃げ道そのものが穴になる形）。
    for name, why in sorted(UNUSED_OK.items()):
        if not why.strip():
            print(f'UNUSED_OK の {name} に理由がありません')
            return 1
        if not _appears_in_repo(name):
            print(f'UNUSED_OK の {name} は repo のどこにも現れません。'
                  '**compose 以外の経路が在るものだけが例外にできます**')
            return 1

    # **走査が壊れていないことを先に確かめます。** 参照が極端に少ないなら
    # 正規表現が外れており、その状態では 0 件を「問題なし」と読めません。
    if len(refs) < (PUBLIC_FLOORS['REFS_FLOOR'] if public else 50):
        print(f'compose の参照が {len(refs)} 件しかありません。'
              '走査が壊れています（実測 2026-09-24 時点で 123 件）')
        return 1

    # **分類が骨抜きになっていないことも確かめます。**
    #
    # 「既定値があるものは落とさない」という枝を無効化すると、この検査は
    # **どんな抜けがあっても 0 件**を返します（変異で実際に素通りしました）。
    # 件数の下限を置いて、分類が生きていることを担保します。
    no_default = [k for k, v in refs.items() if v in (None, '')]
    if len(no_default) < floor('NO_DEFAULT_FLOOR'):
        print(f'既定値を持たない参照が {len(no_default)} 件しかありません'
              f'（下限 {floor('NO_DEFAULT_FLOOR')}）。**既定値の判定が壊れています** ——'
              'この状態ではどんな抜けも検出できません')
        return 1

    # ── 3 つ目の向き: Go が読む env ────────────────────────────────
    go_files = go_sources('server')
    go_reads, go_unresolved, n_helpers = go_env_reads(go_files)
    reach = go_reach(go_files, GO_SERVICE_ROOTS)
    delivered = compose_delivers(files)
    # **走査が壊れていないことを先に確かめます。** 0 件は「問題なし」ではない。
    if len(go_reads) < floor('GO_READS_FLOOR'):
        print(f'server の Go が読む env が {len(go_reads)} 件しかありません'
              f'（下限 {floor('GO_READS_FLOOR')}、実測 2026-12-09 時点で 196 件）。'
              '**Go の走査が壊れています**')
        return 1
    if n_helpers < floor('GO_HELPERS_FLOOR'):
        print(f'os.Getenv 以外の読み手（ヘルパ）が {n_helpers} 個しか見つかりません'
              f'（下限 {floor('GO_HELPERS_FLOOR')}、実測 19 個）。**ヘルパの追跡が壊れています**'
              ' —— この状態では getEnv("X", …) で読まれる名前を見逃します')
        return 1
    if len(reach) < floor('GO_REACH_FLOOR'):
        print(f'4 サービスから届くパッケージが {len(reach)} 個しかありません'
              f'（下限 {floor('GO_REACH_FLOOR')}、実測 95 個）。**import の追跡が壊れています**')
        return 1
    # **形ごとの囮。** その形でしか読まれない名前が見えなくなったら、形を落としている。
    resolved = {k: set(v) for k, v in go_reads.items()}
    resolve_indirect(resolved, go_unresolved, go_files)
    for name, form in sorted(GO_FORM_CANARIES.items()):
        if name not in resolved:
            print(f'囮の {name} が Go の読みに見つかりません。**読み方「{form}」の'
                  '走査が壊れています** —— この形で読まれる名前を全部見逃します'
                  '（コード側で読み方が変わったなら、囮を同じ形の別の名前に替える）')
            return 1
    for name in _CANARY_DEAD:
        if name in go_reads:
            print(f'囮の {name} が Go の読みに出ました。誰も読まないことを実測済みの'
                  '名前です。**Go の走査が数えすぎています**')
            return 1

    # 雛形の走査が壊れていないこと（本物の 2 つが見えること）
    templates = env_templates()
    for must in ('.env.example',) + (() if public else ('deploy/.env.prod.example',)):
        if must not in templates:
            print(f'env の雛形の走査が {must} を見つけません。**走査が壊れています**'
                  ' —— 登録漏れの雛形も見逃します')
            return 1

    # サーバの .env を書くスクリプトと、それが起動する compose。
    # 公開版には両方とも無い（商用の配備。PUBLIC_ONLY_ABSENT）
    setup_args: dict = {}
    setup_names: list[str] = []
    setup_required: set[str] = set()
    if not public:
        with open(os.path.join(ROOT, SETUP_SCRIPT), encoding='utf-8') as fh:
            setup_text = fh.read()
        setup_names = setup_env_names(setup_text)
        if 0 < len(setup_names) < SETUP_NAMES_FLOOR:
            print(f'{SETUP_SCRIPT} が .env に書く名前を {len(setup_names)} 件しか拾えません'
                  f'（下限 {SETUP_NAMES_FLOOR}）。**heredoc の走査が壊れています**')
            return 1
        setup_compose = {k: files[k] for k in SETUP_COMPOSE}
        setup_touched = compose_touches(setup_compose)
        setup_required = set().union(*(compose_required(v) for v in setup_compose.values()))
        setup_args = dict(setup=(setup_names, setup_touched, setup_required),
                          setup_dirs=(setup_text, list(setup_compose.values())),
                          setup_fetch=setup_text)

    with open(EXAMPLE, encoding='utf-8') as fh:
        found = problems(refs, declared, body, compose_text,
                         touched=touched, declared_lines=decl_lines,
                         other_files=files, consumed=consumed,
                         prod_text=prod_text, prod_decl=prod_decl,
                         go_reads=go_reads, go_unresolved=go_unresolved,
                         go_files=go_files, go_reach_set=reach,
                         delivered=delivered, templates=templates,
                         public=public, **setup_args)
    if found:
        print('見つかった問題:')
        for p in found:
            print(f'  - {p}')
        return 1
    have = len(refs & declared.__class__(refs)) if False else len(set(refs) & declared)
    # **落とさないが、黙らせない。** docker では届かない欄を数えて出します。
    if ignored := compose_ignores(decl_lines, touched, consumed):
        print(f'注記 — docker では .env の値が届かない欄が {len(ignored)} 件'
              '（docker 以外の起動では効くので、落としません）:')
        for x in ignored:
            print(f'  - {x}')
    print(f'ok — compose {len(files)} 本・触る名前 {len(touched)} 件、'
          f'.env.example 宣言 {len(decl_lines)} 件（本体の参照 {len(refs)} 件のうち'
          f' {have} 件が記載済み）、'
          '既定値なしの未記載 0 件・どの compose も渡さない欄 0 件、'
          + ('公開版の木なので商用の配備の検査（env_file・server-setup.sh）は外した、'
             if public else
             f'env_file の service {n_envfile} 本・'
             f'deploy/.env.prod.example 宣言 {len(prod_decl or {})} 件で'
             '効かない宣言 0 件・注記だけのブロック 0 件、') +
          f'Go が読む env {len(go_reads)} 件（読み手 {n_helpers} 個・'
          f'4 サービスから届くパッケージ {len(reach)} 個）で compose が値を入れない名前は'
          f'例外 {len(CODE_ENV_OK)} 件のみ、env の雛形 {len(templates)} 本はすべて登録済み'
          + ('' if public else
             f'、{SETUP_SCRIPT} が .env に書く {len(setup_names)} 名はすべて compose が使い、'
             f'必須の {len(setup_required)} 名（{"・".join(sorted(setup_required))}）を書いている'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
