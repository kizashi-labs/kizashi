package main

import (
	"io"
	"os"

	"github.com/edr-platform/agent/internal/logging"
	"github.com/edr-platform/agent/internal/supervision"
)

// agentLogWriter returns where the agent's log lines go once its own log file
// (lf) is open.
//
// **ウォッチドッグの下では stdout に複製しません。** ウォッチドッグは子の
// stdout/stderr を agent-stderr.log に残すので、全行を stdout にも書くと
// agent.log と同じ内容がもう 1 本でき、ディスクを倍使っていました。ファイルを
// 開けた後の行は agent.log にあります。agent-stderr.log には、ファイルを開く前の
// 出力と、slog を通らないパニック（Go は fd 2 へ直接書きます）だけが残ります。
//
// 監督の有無が分からない（Unknown）ときは複製を残します。黙って 1 本減らすより、
// 重複のほうが害が小さいからです。それ以外は WithStdStream の規則どおり
// （通常ファイルへリダイレクトされた stdout には書かず、端末・パイプ・ソケット
// には書く）。docker のイメージはエージェントを直接起動するので、docker logs
// にはこれまでどおり全行が出ます。
func agentLogWriter(lf io.Writer, sup supervision.State) io.Writer {
	if sup == supervision.Supervised {
		return &logging.BestEffort{Writers: []io.Writer{lf}}
	}
	return logging.WithStdStream(os.Stdout, lf)
}
