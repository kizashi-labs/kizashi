package main

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/edr-platform/agent/internal/supervision"
)

// stdout をパイプに差し替えて、agentLogWriter の 1 行がどこへ行くかを見る。
// ウォッチドッグが子の stdout を受けるのもパイプです。
func writeThroughAgentLog(t *testing.T, sup supervision.State) (stdout, file string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	var lf bytes.Buffer
	if _, err := agentLogWriter(&lf, sup).Write([]byte("line\n")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	return string(got), lf.String()
}

// ウォッチドッグの下では stdout に複製しないこと。ウォッチドッグは子の stdout を
// agent-stderr.log に残すので、複製すると agent.log と同じ内容がもう 1 本できる。
func TestAgentLogIsNotMirroredToTheWatchdog(t *testing.T) {
	stdout, file := writeThroughAgentLog(t, supervision.Supervised)
	if stdout != "" {
		t.Errorf("ウォッチドッグの下で stdout に %q を書きました。"+
			"**agent-stderr.log に agent.log と同じ行が溜まります**", stdout)
	}
	if file != "line\n" {
		t.Errorf("ログファイルに書かれていません: %q", file)
	}
}

// ウォッチドッグの下でないとき・分からないときは、今までどおり stdout にも書くこと
// （docker のイメージはエージェントを直接起動し、docker logs はパイプから読む）。
func TestAgentLogIsMirroredWhenNotSupervised(t *testing.T) {
	for _, sup := range []supervision.State{supervision.Unsupervised, supervision.Unknown} {
		stdout, file := writeThroughAgentLog(t, sup)
		if stdout != "line\n" {
			t.Errorf("%s: stdout に書かれていません: %q（docker logs から読めなくなります）", sup, stdout)
		}
		if file != "line\n" {
			t.Errorf("%s: ログファイルに書かれていません: %q", sup, file)
		}
	}
}
