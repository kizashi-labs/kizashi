#!/usr/bin/env python3
"""ログを stdout/stderr へ写すのは、それが通常ファイルでないときだけであること。

対象:
  agent/internal/logging/stdstream.go
  agent/cmd/agent/logwriter.go

launchd の StandardOutPath / StandardErrorPath は誰も回転させないファイルで、
launchd が fd を持ち続けるので newsyslog でも回せない。そこへ全行を写すと、
自分で回している watchdog.log / agent.log の写しが上限なく伸びる（#1417）。
逆に写すのを一律にやめると、`journalctl -u edr-agent` を案内している手順書が
何も読めなくなる。ウォッチドッグの下のエージェントは、写すと agent-stderr.log が
agent.log の写しになる。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

S = 'agent/internal/logging/stdstream.go'
W = 'agent/cmd/agent/logwriter.go'

CASES = [
    (S, '\tif redirectedToFile(std) {\n',
        '\tif false && redirectedToFile(std) {\n',
     '通常ファイルの std にも写す（launchd の写しが上限なく伸びる）'),
    (S, '\treturn &BestEffort{Writers: []io.Writer{std, own}}\n',
        '\treturn &BestEffort{Writers: []io.Writer{own}}\n',
     'パイプ・ソケットの std にも写さない（journalctl に何も出なくなる）'),
    (W, '\tif sup == supervision.Supervised {\n',
        '\tif false && sup == supervision.Supervised {\n',
     'ウォッチドッグの下でも stdout に写す（agent-stderr.log が agent.log の写しになる）'),
]

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run',
         'TestWithStdStream|TestAgentLogIs', './internal/logging/', './cmd/agent/'],
    cwd='agent',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
