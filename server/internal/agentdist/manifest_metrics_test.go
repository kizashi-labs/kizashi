package agentdist

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/srcscan"
)

func gaugeValue(t *testing.T, g interface{ Write(*dto.Metric) error }) float64 {
	t.Helper()
	var m dto.Metric
	if err := g.Write(&m); err != nil {
		t.Fatalf("gauge を読めません: %v", err)
	}
	return m.GetGauge().GetValue()
}

// 配布できない状態が 0、できる状態が 1 になること。
//
// **この判定は CheckManifest の写しではありません** —— Observe は
// CheckManifest をそのまま呼びます。ここで固定するのは「その結果が指標に
// 出ること」です。同じ事実を 2 か所で判定すると片方だけが古くなります。
func TestObserveReportsWhatCheckManifestSays(t *testing.T) {
	dir := t.TempDir()

	// マニフェストが無い＝配布できない。
	st := Observe(dir, "1.0.0")
	if st.Deliverable() {
		t.Fatal("前提が崩れています: 空のディレクトリで配布可能になっています")
	}
	if v := gaugeValue(t, metrics.AgentManifestDeliverable); v != 0 {
		t.Errorf("配布できないのに deliverable=%v", v)
	}
}

// ★**起動時に 1 回測るだけでは足りません。**
//
// 配布物は main への push で CI が自動配信するので、**api を再起動しなくても
// 入れ替わります**。2026-09-10 に実際にそれが起き、13 件すべてが不一致のまま
// 1 日近く気づかれませんでした。
//
// 「途中で壊れたことに気づけるか」を固定します。**Watch を起動時 1 回の
// Observe に戻す変更は、ここで落ちます。**
func TestWatchNoticesBreakageAfterStart(t *testing.T) {
	dir := t.TempDir()
	// 起動時点では「配布できない」（マニフェストが無い）。
	metrics.AgentManifestDeliverable.Set(42) // 触られなければ 42 のまま残る
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go Watch(ctx, dir, "1.0.0", 20*time.Millisecond, nil)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if gaugeValue(t, metrics.AgentManifestDeliverable) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if v := gaugeValue(t, metrics.AgentManifestDeliverable); v != 0 {
		t.Fatalf("Watch が起動直後に観測していません: deliverable=%v", v)
	}

	// **ここからが本題。** 起動後にディレクトリの中身が変わったとき、
	// 次の観測で拾い直すこと。壊れた状態を作り、件数が動くのを見ます。
	if err := os.WriteFile(filepath.Join(dir, "release.json"),
		[]byte(`{"schema_version":1,"version":"1.0.0","artifacts":[`+
			`{"name":"edr-agent-linux-amd64","os":"linux","arch":"amd64",`+
			`"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}`),
		0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if gaugeValue(t, metrics.AgentManifestBadArtifacts) > 0 {
			return // 起動後の変化を拾った
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("起動後に配布物が壊れても、Watch が拾い直していません。" +
		"起動時 1 回の観測では、CI の自動配信で入れ替わったことに気づけません")
}

// 間隔に 0 以下を渡しても暴走しないこと（既定に落ちる）。
// **`time.NewTicker(0)` は panic します。**
func TestWatchDoesNotPanicOnZeroInterval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	Watch(ctx, t.TempDir(), "1.0.0", 0, nil) // 戻ってくれば合格
}

// main.go が Observe を呼び、Watch を起動していること。
// **指標が正しくても、呼ばれなければ 0 のままです。**
func TestMainWiresTheObserver(t *testing.T) {
	body, err := srcscan.ReadCode(filepath.Join("..", "..", "cmd", "api", "main.go"))
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	for _, want := range []string{"agentdist.Observe(", `safego.Loop("agentdist.Watch", func() {`, "agentdist.Watch(ctx,"} {
		if !strings.Contains(body, want) {
			t.Errorf("main.go が %s を含みません。"+
				"配布が止まっていることを誰も測らなくなります", want)
		}
	}
	// **起動時 1 回に戻す変更**を留めます。
	if strings.Contains(body, "agentdist.CheckManifest(") {
		t.Error("main.go が CheckManifest を直接呼んでいます。" +
			"Observe を通さないと指標に出ません（判定は同じでも、" +
			"docker logs にしか残らない状態に戻ります）")
	}
}
