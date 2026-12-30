package agentdist

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/metrics"
)

// **版を上げずに作り直した置き場を「署名待ち」と呼ばないこと。**
//
// main から api を作り直すと、エージェントは新しいコードで焼かれますが
// `server/VERSION` は署名済みの版のままです。置き場の中身は配布中と必ず違うので、
// awaiting_signature にすると EDRAgentBuildAwaitingSignature が**次の版上げまで
// 鳴り続けます**。実測 (2026-11-09、検証 EC2):
//
//	WARN イメージの配布物を署名待ちとして置きました。… serving=1.4.38 image_version=1.4.38
//
// しかも署名しても端末は同じ版を受け取りません（版据え置きの差し替えになるだけ）。
func TestSameVersionStagedSetIsNotAwaitingSignature(t *testing.T) {
	dst := servedSigned(t, "1.4.38", map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.38"})
	src := image(t, map[string]string{"edr-agent-linux-amd64": "AGENT-main-newer-code"})

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	p, err := Place(src, dst, "1.4.38")
	if err != nil {
		t.Fatalf("Place: %v", err)
	}
	// 配布中の一式を守ることは変わらない（中身は置き場へ）。
	if p.Mode != PlaceHeld || p.HeldVersion != "1.4.38" {
		t.Fatalf("Place = %+v, want held at 1.4.38", p)
	}
	if got := read(t, filepath.Join(dst, StagedDirName, "1.4.38", "edr-agent-linux-amd64")); got != "AGENT-main-newer-code" {
		t.Errorf("置き場に作り直した中身がありません: %q", got)
	}

	st := Observe(dst, "1.4.38")
	if !st.Deliverable() {
		t.Fatalf("前提: 配れているはず: %s", st.Reason())
	}
	if st.Staged == nil || st.Staged.State != StagedVersionNotRaised {
		t.Fatalf("Staged = %+v, want state=%s", st.Staged, StagedVersionNotRaised)
	}
	if !strings.Contains(st.Staged.Reason, "1.4.38") {
		t.Errorf("理由に配布中の版がありません: %q", st.Staged.Reason)
	}
	if v := gaugeValue(t, metrics.AgentDistStaged.WithLabelValues(StagedAwaitingSignature)); v != 0 {
		t.Errorf("edr_agent_dist_staged{state=awaiting_signature} = %v, want 0（鳴り続ける）", v)
	}
	if v := gaugeValue(t, metrics.AgentDistStaged.WithLabelValues(StagedVersionNotRaised)); v != 1 {
		t.Errorf("edr_agent_dist_staged{state=version_not_raised} = %v, want 1（見えなくなる）", v)
	}

	// 毎回の起動で出る WARN は本当の署名待ちを埋めるので、INFO で出す。
	logs := buf.String()
	if strings.Contains(logs, StagedAwaitingSignatureMsg) {
		t.Errorf("版が上がっていないのに「署名待ち」の WARN を出しました:\n%s", logs)
	}
	if !strings.Contains(logs, "level=INFO") || !strings.Contains(logs, StagedVersionNotRaisedMsg) {
		t.Errorf("版が上がっていないことがログに出ていません:\n%s", logs)
	}
}

// **版を上げた置き場は、今までどおり署名待ち。** 区別を足したことで
// 本当の署名待ちまで黙らせていないこと（このテストの対照）。
func TestRaisedVersionStagedSetStillAwaitsSignature(t *testing.T) {
	dst := servedSigned(t, "1.4.38", map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.38"})
	src := image(t, map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.39"})

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	if _, err := Place(src, dst, "1.4.39"); err != nil {
		t.Fatal(err)
	}
	st := Observe(dst, "1.4.38")
	if st.Staged == nil || st.Staged.State != StagedAwaitingSignature {
		t.Fatalf("Staged = %+v, want awaiting_signature", st.Staged)
	}
	if v := gaugeValue(t, metrics.AgentDistStaged.WithLabelValues(StagedVersionNotRaised)); v != 0 {
		t.Errorf("version_not_raised = %v, want 0", v)
	}
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), StagedAwaitingSignatureMsg) {
		t.Errorf("署名待ちの WARN が出ていません:\n%s", buf.String())
	}
}

// **同じ版でも署名されていれば awaiting_restart のまま。** 署名は人の意思なので、
// 版の比較で「無かったこと」にはしない（入れ替えるかは readyToPromote が決める）。
func TestSameVersionSignedStagedSetIsAwaitingRestart(t *testing.T) {
	dst := servedSigned(t, "1.4.38", map[string]string{"edr-agent-linux-amd64": "AGENT-1.4.38"})
	src := image(t, map[string]string{"edr-agent-linux-amd64": "AGENT-other"})
	if _, err := Place(src, dst, "1.4.38"); err != nil {
		t.Fatal(err)
	}
	signDir(t, filepath.Join(dst, StagedDirName, "1.4.38"), "1.4.38")
	if st := CheckManifest(dst, "1.4.38"); st.Staged == nil || st.Staged.State != StagedAwaitingRestart {
		t.Fatalf("Staged = %+v, want awaiting_restart", st.Staged)
	}
}

// 言い切れないもの（版の形をしていない・配布中の版が分からない）は、
// 署名待ちの側に倒す。「署名不要」に倒すと本当の署名待ちを黙らせる。
func TestVersionNotRaised(t *testing.T) {
	cases := []struct {
		served, staged string
		want           bool
	}{
		{"1.4.38", "1.4.38", true},
		{"1.4.38", "1.4.37", true},
		{"v1.4.38", "1.4.38", true},
		{"1.4.38", "1.4.39", false},
		{"1.4.38", "1.5.0", false},
		{"1.4.38", "main-cd973f7", false}, // CI 配備のイメージの版
		{"1.4.38", "unversioned", false},
		{"", "1.4.38", false},
		{"1.4.38", "", false},
	}
	for _, c := range cases {
		if got := versionNotRaised(c.served, c.staged); got != c.want {
			t.Errorf("versionNotRaised(%q, %q) = %v, want %v", c.served, c.staged, got, c.want)
		}
	}
}
