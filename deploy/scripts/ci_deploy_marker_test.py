#!/usr/bin/env python3
"""docker.yml の検証環境への配備が、実機確認中の印を見ることを留める。

**この配備は 4 つのサービスをまとめて入れ替えるのに、印を見ていなかった。**
人とセッションは印を見る決まり（CLAUDE.md）なのに、いちばん大きく入れ替える
自動の経路だけが素通りしていた。

ここでは docker.yml の deploy ステップから**組み立ての部分そのもの**
（`{ … } > "${RUNNER_TEMP}/deploy.sh"`）を取り出して bash で実行し、できた
スクリプトを、docker と curl を偽物にして実際に流す。組み立ての順を文字列で
照合するより、本物の組み立てを動かす方が崩れたときに確実に落ちる。

`python3 deploy/scripts/ci_deploy_marker_test.py` で走ります。
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DOCKER_YML = os.path.join(ROOT, ".github", "workflows", "docker.yml")
VERIFY_MARKER = os.path.join(ROOT, "scripts", "verify-marker.sh")

OTHERS = "#1426 api=local-ff8b6fc6 を固定 開始 2026-10-05T22:12Z 期限 2099-01-01T00:00Z\n"

# 偽の docker: 呼ばれた引数と、そのときの印の中身を記録する。
# `compose … up` のときに印が無ければ「印を持たずに入れ替えた」ことになる。
FAKE_DOCKER = """#!/bin/sh
# 本物の `docker login --password-stdin` は標準入力を読み切る。読まないと
# `curl | docker login` が SIGPIPE（141）でまれに落ちる。
case "$1" in login) cat >/dev/null;; esac
# inspect: どのコンテナも FAKE_RUNNING_IMAGE の版で動いていることにする（無ければ何も返さない）。
case "$1" in inspect) [ -n "${FAKE_RUNNING_IMAGE:-}" ] && echo "$FAKE_RUNNING_IMAGE"; exit 0;; esac
{
  printf 'docker %s\\n' "$*"
  case "$*" in *" up "*) printf 'marker-at-up: %s\\n' "$(head -n1 "$VERIFY_MARKER" 2>/dev/null || echo なし)";; esac
} >> "$CALLS"
case "$*" in *" up "*) [ -n "${FAIL_UP:-}" ] && exit 1;; esac
exit 0
"""
# 偽の curl: `-o <file>` 付きなら verify-marker.sh を配る（FAKE_VM_SRC）。無ければトークンを返す。
FAKE_CURL = """#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift 2;; *) shift;; esac
done
if [ -n "$out" ]; then cp "$FAKE_VM_SRC" "$out"; else echo token; fi
"""


def read(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def composition_block() -> str:
    """docker.yml の deploy ステップが deploy.sh を組み立てる部分（`{` から `> …deploy.sh"` まで）。"""
    text = read(DOCKER_YML)
    step = text[text.index("Pull latest images & restart app services over SSM"):]
    end = step.index('} > "${RUNNER_TEMP}/deploy.sh"')
    start = step.rindex("\n          {\n", 0, end) + len("\n          {\n")
    lines = step[start:end].splitlines()
    return "\n".join(line[12:] if line.startswith(" " * 12) else line.lstrip() for line in lines)


class CiDeployMarkerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.marker = os.path.join(d, ".verify-in-progress")
        self.shadow = self.marker + ".shadow"
        self.calls = os.path.join(d, "calls")
        self.bin = os.path.join(d, "bin")
        self.edr = os.path.join(d, "edr-platform")
        os.mkdir(self.bin)
        os.mkdir(self.edr)
        for name, body in (("docker", FAKE_DOCKER), ("curl", FAKE_CURL)):
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, 0o755)

        # docker.yml の組み立てを、ランナーと同じくリポジトリの直下で実行する。
        self.script = os.path.join(d, "deploy.sh")
        self.compose_script("sha-abc1234")

    def compose_script(self, image_tag: str) -> None:
        env = dict(os.environ, IMAGE_TAG=image_tag, GHCR_USER="owner",
                   url="https://example.invalid/token", vm_url="https://example.invalid/vm", GITHUB_RUN_ID="42",
                   GITHUB_RUN_ATTEMPT="1", GITHUB_ACTOR="someone")
        with open(self.script, "w", encoding="utf-8") as out:
            r = subprocess.run(["bash", "-c", "set -euo pipefail\n{\n" + composition_block() + "\n}"],
                               cwd=ROOT, env=env, stdout=out, stderr=subprocess.PIPE, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def git_history(self) -> tuple[str, str]:
        """EDR_DIR を、origin の main が A → B の 2 コミットを持つクローンにする。(A, B) を返す。"""
        origin = os.path.join(self.tmp.name, "origin.git")
        work = os.path.join(self.tmp.name, "work")
        g = lambda *a, cwd=None: subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()
        g("init", "-q", "--bare", "-b", "main", origin)
        g("init", "-q", "-b", "main", work)
        revs = []
        for name in ("A", "B"):
            with open(os.path.join(work, "f"), "w") as f:
                f.write(name)
            g("add", "f", cwd=work)
            g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", name, cwd=work)
            revs.append(g("rev-parse", "HEAD", cwd=work))
        g("push", "-q", origin, "main", cwd=work)
        os.rmdir(self.edr)
        g("clone", "-q", origin, self.edr)
        return revs[0], revs[1]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def deploy(self, **extra: str) -> subprocess.CompletedProcess:
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"],
                   VERIFY_MARKER=self.marker, CALLS=self.calls, EDR_DIR=self.edr,
                   FAKE_VM_SRC=VERIFY_MARKER)
        env.update(extra)
        return subprocess.run(["bash", self.script], env=env, capture_output=True, text=True)

    def docker_calls(self) -> str:
        return read(self.calls) if os.path.exists(self.calls) else ""

    def test_refuses_a_tampered_or_missing_marker_tool(self) -> None:
        """取ってきた verify-marker.sh がこのランのものと違えば、印を見ずには入れ替えない。"""
        bad = os.path.join(self.tmp.name, "bad.sh")
        with open(bad, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")   # 何でも「取れました」と言う偽物
        r = self.deploy(FAKE_VM_SRC=bad)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.docker_calls(), "")
        self.assertIn("::error::verify-marker.sh を取れないか", r.stdout + r.stderr)

    def test_refuses_to_deploy_while_someone_is_verifying(self) -> None:
        """**本体。** 印があれば何も入れ替えず、理由を ::error:: で出して失敗する。"""
        with open(self.marker, "w", encoding="utf-8") as f:
            f.write(OTHERS)
        r = self.deploy()
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 3, out)
        self.assertEqual(self.docker_calls(), "", "印があるのに docker に触れています")
        self.assertIn("::error::検証サーバで実機確認中", out)
        self.assertIn("#1426", out, "印の中身を出していません")
        self.assertEqual(read(self.marker), OTHERS, "他人の印が変わっています")

    def test_respects_a_marker_removed_behind_the_tools_back(self) -> None:
        """印が `rm` されていても、影が有効なら入れ替えない（verify-marker.sh の約束がそのまま効く）。"""
        with open(self.marker, "w", encoding="utf-8") as f:
            f.write(OTHERS)
        os.link(self.marker, self.shadow)
        os.remove(self.marker)
        r = self.deploy()
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(self.docker_calls(), "")

    def test_holds_its_own_marker_while_replacing_and_releases_it(self) -> None:
        r = self.deploy()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = self.docker_calls()
        self.assertIn("pull api detection ingestion frontend", calls)
        self.assertIn("up -d api detection ingestion frontend", calls)
        self.assertRegex(calls, r"marker-at-up: ci-deploy-42 docker\.yml が .* sha-abc1234 へ入れ替え中 開始 \S+ 期限 ",
                         "入れ替えの間に CI の印（期限つき）が立っていません")
        self.assertFalse(os.path.exists(self.marker), "終わっても CI の印が残っています")
        self.assertFalse(os.path.exists(self.shadow), "終わっても CI の印の影が残っています")

    def test_releases_its_marker_even_when_the_deploy_fails(self) -> None:
        r = self.deploy(FAIL_UP="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(os.path.exists(self.marker), "失敗した配備の印が残り、以後の作業を止めます")
        self.assertFalse(os.path.exists(self.shadow))

    def test_refuses_to_overwrite_a_newer_running_version(self) -> None:
        """**本体（#1534 の続き）。** 動いている版（B）より古い版（A）は入れない。

        2026-10-14 20:02Z にディスパッチした de0be92 の配備が 00:33Z に走り、
        #1522 入りの detection を #1522 前に戻した。印は「確認中か」しか見ない。
        """
        a, b = self.git_history()
        self.compose_script("sha-" + a[:7])
        r = self.deploy(FAKE_RUNNING_IMAGE="ghcr.io/x/edr-platform-server-detect:local-" + b[:8])
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 4, out)
        self.assertIn("::error::入れようとしている", out)
        self.assertNotIn(" up ", self.docker_calls(), "古い版で入れ替えています")
        self.assertNotIn(" pull ", self.docker_calls())
        self.assertFalse(os.path.exists(self.marker), "止めたあとも CI の印が残っています")

    def test_deploys_a_newer_version_over_an_older_one(self) -> None:
        a, b = self.git_history()
        self.compose_script("sha-" + b[:7])
        r = self.deploy(FAKE_RUNNING_IMAGE="ghcr.io/x/edr-platform-server-api:sha-" + a[:7])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("up -d api detection ingestion frontend", self.docker_calls())

    def test_allow_older_deploy_overrides(self) -> None:
        """意図して戻すときは ALLOW_OLDER_DEPLOY=1 で通る。"""
        a, b = self.git_history()
        self.compose_script("sha-" + a[:7])
        r = self.deploy(FAKE_RUNNING_IMAGE="ghcr.io/x/edr-platform-server-api:sha-" + b[:7], ALLOW_OLDER_DEPLOY="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("up -d api detection ingestion frontend", self.docker_calls())

    def test_refuses_to_run_without_the_marker_tool_url(self) -> None:
        """ci-deploy-remote.sh を単体で（URL と SHA-256 なしで）流しても、印を見ずに入れ替えない。"""
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"],
                   VERIFY_MARKER=self.marker, CALLS=self.calls, EDR_DIR=self.edr, FAKE_VM_SRC=VERIFY_MARKER,
                   IMAGE_TAG="sha-abc1234", GHCR_USER="o", GHCR_TOKEN_URL="u", DEPLOY_OWNER="ci-deploy-1")
        r = subprocess.run(["bash", os.path.join(HERE, "ci-deploy-remote.sh")], env=env,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.docker_calls(), "")


class ExecStepCleanupTest(unittest.TestCase):
    """`exec bash …ssm-run.sh` で終わるステップに、後片付けの trap を置かない。

    exec はシェルを置き換えるので、同じステップで張った `trap … EXIT` は成功時も
    失敗時も取り消し時も走らない（#1301 の再レビューで、GHCR トークンと
    verify-marker.sh が S3 に残っていた）。後片付けは always() の別ステップで行う。
    """

    @staticmethod
    def steps(text: str) -> list[str]:
        return text.split("\n      - ")[1:]

    def test_no_trap_in_steps_that_exec(self) -> None:
        wf = os.path.join(ROOT, ".github", "workflows")
        for name in sorted(os.listdir(wf)):
            for step in self.steps(read(os.path.join(wf, name))):
                if "exec bash" not in step:
                    continue
                traps = [line.strip() for line in step.splitlines() if line.strip().startswith("trap ")]
                self.assertEqual(traps, [], f"{name}: exec で終わるステップの trap は走らない: {step.splitlines()[0]}")

    def test_transfer_objects_are_removed_by_an_always_step(self) -> None:
        steps = self.steps(read(DOCKER_YML))
        deploy = next(s for s in steps if s.startswith("name: Pull latest images & restart app services over SSM"))
        cleanup = next((s for s in steps if s.startswith("name: Remove SSM transfer objects")), "")
        self.assertIn("if: always()", cleanup)
        uploaded = [line.split("/")[-1].rstrip('"') for line in deploy.splitlines()
                    if line.strip().startswith(("key=", "vm_key="))]
        self.assertEqual(len(uploaded), 2, uploaded)
        for obj in uploaded:
            self.assertIn(obj, cleanup, f"{obj} を上げているのに消していない")


if __name__ == "__main__":
    unittest.main(verbosity=2)
