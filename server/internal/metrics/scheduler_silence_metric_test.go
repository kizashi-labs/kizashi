package metrics

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**沈黙を測る警報は last_run ではなく last_tick を見ること。**
//
// `tick.Exclusive` は窓を取れなかったインスタンスで何もしない（同じ窓を二度
// 走らせないため。migration 487 / `scheduler_leases`）。正しい動作だが、
// 譲った側では `edr_scheduler_last_run_timestamp_seconds` が「最後に勝った
// 時刻」で凍る。3 インスタンス構成では毎周期 2 つが譲り、api は detection より
// 5 秒あとに tick するので**同じ仕事で毎回譲る側に固定される**。8 日で
// EDRSchedulerSilentTooLong が鳴り、**その後どれだけ健全でも消えない。**
//
// Prometheus v0.54.1 の promql エンジンで実測（2026-09-24）:
//
//	last_run で測る   → 譲り続けているワーカーと止まったワーカーの両方が鳴る
//	last_tick で測る  → 止まった方だけが鳴る
//
// **鳴り続ける警報は無視される習慣を作るので、沈黙より悪い。**
// この検査は、次に誰かが「素直な」last_run に戻したときに落ちる。

var (
	alertNameRe    = regexp.MustCompile(`(?m)^\s*-\s*alert:\s*(\S+)`)
	lastRunMetric  = "edr_scheduler_last_run_timestamp_seconds"
	lastTickMetric = "edr_scheduler_last_tick_timestamp_seconds"
)

// silenceAlerts — 「回っていないこと」を測っている警報。
var silenceAlerts = []string{"EDRSchedulerStalled", "EDRSchedulerSilentTooLong"}

// alertBody は、その警報の宣言から次の警報の宣言までを返す（コメント込み）。
func alertBody(src, name string) string {
	i := strings.Index(src, "- alert: "+name)
	if i < 0 {
		return ""
	}
	rest := src[i+len("- alert: "+name):]
	if m := alertNameRe.FindStringIndex(rest); m != nil {
		return rest[:m[0]]
	}
	return rest
}

// exprOf は body から expr: の値だけを取り出す（コメントを含めない）。
//
// **コメントを含めると、この検査は何も言わなくなる。** last_run が
// 「以前はこう書いていた」という注記として残っているので、body 全体を
// 見ると必ず両方が見つかる。
func exprOf(body string) string {
	i := strings.Index(body, "expr:")
	if i < 0 {
		return ""
	}
	var out []string
	for _, line := range strings.Split(body[i:], "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if len(out) > 0 && (strings.HasPrefix(t, "for:") || strings.HasPrefix(t, "labels:") ||
			strings.HasPrefix(t, "annotations:")) {
			break
		}
		out = append(out, t)
	}
	return strings.Join(out, "\n")
}

func TestSilenceAlertsUseTheTickMetric(t *testing.T) {
	path := filepath.Join("..", "..", "..", "deploy", "prometheus", "rules", "edr-alerts.yml")
	src, err := srcscan.ReadCode(path)
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}

	for _, name := range silenceAlerts {
		body := alertBody(src, name)
		if body == "" {
			t.Errorf("%s が見つかりません。名前が変わったならこの検査の目印も直すこと", name)
			continue
		}
		expr := exprOf(body)
		if expr == "" {
			t.Errorf("%s の expr が読めません", name)
			continue
		}
		if !strings.Contains(expr, lastTickMetric) {
			t.Errorf("%s が %s を見ていません。"+
				"譲る側に固定されたインスタンスで永久に鳴ります", name, lastTickMetric)
		}
		if strings.Contains(expr, lastRunMetric) {
			t.Errorf("%s の expr が %s を見ています。"+
				"譲った側の last_run は凍るので、健全なクラスタで鳴り続けます", name, lastRunMetric)
		}
	}

	// 前提: この 2 本が「回っていないこと」を測る形のままであること。
	// 形が変わったなら、この検査の前提も変わっている。
	if !strings.Contains(src, "time() - "+lastTickMetric) {
		t.Error("premise broken: `time() - last_tick` の形がどこにもありません")
	}
}
