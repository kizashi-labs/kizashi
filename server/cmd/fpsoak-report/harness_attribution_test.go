package main

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The titles heartbeat monitoring actually emitted in the reference soak
// (docs/results/baseline_fp_soak.csv) — 20 offline + 20 health warnings, 40 of
// that file's 208 alerts (19.2%). Classification is asserted against those exact
// strings because a rewording would silently move a fifth of the run across the
// line the gate now compares on, and it would look like a detection change.
func TestIsHarnessArtifact(t *testing.T) {
	harness := []string{
		"エージェントオフライン: fpsim-wks-0010",
		"エージェントオフライン: fpsim-adm-0008",
		"エージェント fpsim-bkp-0000 ヘルス警告",
		"エージェント fpsim-dev-0002 ヘルス警告",
	}
	for _, title := range harness {
		if !isHarnessArtifact(title) {
			t.Errorf("harness alert not classified: %q", title)
		}
	}

	// Detection content — including alerts that merely mention an agent or a
	// simulated hostname — must never be reclassified as rig noise.
	detection := []string{
		"[SIGMA] 疑わしいPowerShell実行",
		"[HEURISTIC] ランサムウェアの疑い: プロセス 'go' が30秒内に多数のファイルを破壊的操作",
		"[BEHAVIORAL] RDPブルートフォース検知",
		"通常見られないプロセスが不審な場所から実行: MsMpEng.exe",
		"[KILLCHAIN] 多段攻撃の疑い: 複数段のATT&CK戦術を観測",
		"エージェント改ざんの疑い", // agent-related wording, but a real detection
	}
	for _, title := range detection {
		if isHarnessArtifact(title) {
			t.Errorf("detection alert misclassified as harness noise: %q", title)
		}
	}
}

func harnessRows() []AlertRow {
	now := time.Now()
	var rows []AlertRow
	// 3 hosts × (1 offline + 1 health) = 6 harness alerts
	for _, h := range []string{"fpsim-wks-0001", "fpsim-wks-0002", "fpsim-dev-0003"} {
		rows = append(rows,
			AlertRow{ID: "o-" + h, Title: "エージェントオフライン: " + h, Severity: 7, AgentID: h, CreatedAt: now},
			AlertRow{ID: "h-" + h, Title: "エージェント " + h + " ヘルス警告", Severity: 5, AgentID: h, CreatedAt: now},
		)
	}
	// 4 detection alerts across 2 rules
	rows = append(rows,
		AlertRow{ID: "d1", RuleID: "r-1", Title: "[SIGMA] 疑わしいPowerShell実行", Severity: 7, AgentID: "fpsim-wks-0001", CreatedAt: now},
		AlertRow{ID: "d2", RuleID: "r-1", Title: "[SIGMA] 疑わしいPowerShell実行", Severity: 7, AgentID: "fpsim-wks-0002", CreatedAt: now},
		AlertRow{ID: "d3", Title: "[BEHAVIORAL] RDPブルートフォース検知", Severity: 8, AgentID: "fpsim-dev-0003", CreatedAt: now},
		AlertRow{ID: "d4", Title: "[BEHAVIORAL] RDPブルートフォース検知", Severity: 8, AgentID: "fpsim-dev-0003", CreatedAt: now},
	)
	return rows
}

// The split must be additive: nothing is dropped from the headline figure. A soak
// that quietly discards some of its own alerts is a soak whose number cannot be
// trusted, so the total stays whole and only gains an explained breakdown.
func TestAggregateSplitsHarnessWithoutDroppingAnything(t *testing.T) {
	sc := Aggregate(harnessRows(), 1.0, map[string]string{}, 3)

	if sc.TotalAlerts != 10 {
		t.Fatalf("TotalAlerts = %d, want 10 (nothing may be dropped)", sc.TotalAlerts)
	}
	if sc.HarnessAlerts != 6 {
		t.Errorf("HarnessAlerts = %d, want 6", sc.HarnessAlerts)
	}
	if sc.DetectionAlerts != 4 {
		t.Errorf("DetectionAlerts = %d, want 4", sc.DetectionAlerts)
	}
	if sc.HarnessAlerts+sc.DetectionAlerts != sc.TotalAlerts {
		t.Errorf("split does not add up: %d + %d != %d",
			sc.HarnessAlerts, sc.DetectionAlerts, sc.TotalAlerts)
	}
	// 1.0 host-day → rate == count × 1000
	if sc.Rate != 10000 {
		t.Errorf("Rate = %.1f, want 10000 (the headline figure must stay whole)", sc.Rate)
	}
	if sc.DetectionRate != 4000 {
		t.Errorf("DetectionRate = %.1f, want 4000", sc.DetectionRate)
	}
}

func TestRuleStatCarriesHarnessFlag(t *testing.T) {
	sc := Aggregate(harnessRows(), 1.0, map[string]string{}, 3)
	for _, r := range sc.Rules {
		want := isHarnessArtifact(r.Title)
		if r.Harness != want {
			t.Errorf("rule %q: Harness = %v, want %v", r.Title, r.Harness, want)
		}
	}
}

// A run with no harness alerts must render exactly as before — the breakdown and
// its explanatory note appear only when there is something to explain.
func TestMarkdownOmitsBreakdownWhenNoHarnessAlerts(t *testing.T) {
	rows := []AlertRow{
		{ID: "d1", RuleID: "r-1", Title: "[SIGMA] 疑わしいPowerShell実行", Severity: 7, AgentID: "h1", CreatedAt: time.Now()},
	}
	sc := Aggregate(rows, 1.0, map[string]string{}, 1)
	var b strings.Builder
	if err := WriteMarkdown(&b, sc, MarkdownMeta{RunLabel: "test", EventsTotal: 1}); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}
	if strings.Contains(b.String(), "測定ハーネス由来") {
		t.Error("breakdown rendered even though the run had no harness alerts")
	}
}

func TestMarkdownShowsBreakdownAndMarksHarnessRows(t *testing.T) {
	sc := Aggregate(harnessRows(), 1.0, map[string]string{}, 3)
	var b strings.Builder
	if err := WriteMarkdown(&b, sc, MarkdownMeta{RunLabel: "test", EventsTotal: 100}); err != nil {
		t.Fatalf("WriteMarkdown: %v", err)
	}
	out := b.String()
	for _, want := range []string{"検知コンテンツ由来", "測定ハーネス由来", "⚙️"} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	// The headline total must still be the unadjusted one.
	if !strings.Contains(out, "**10**") {
		t.Error("markdown no longer reports the unadjusted total")
	}
}

// ─── 比較対象は検知コンテンツ由来 ────────────────────────────────

// offlineRow / healthRow are the two alerts the rig raises per simulated host
// when the soak ends. They are spelled out here rather than generated so the
// tests below fail if isHarnessArtifact's matching is narrowed.
func offlineRow(host string) AlertRow {
	return AlertRow{ID: "off-" + host, Title: "エージェントオフライン: " + host,
		Severity: 8, AgentID: host, CreatedAt: time.Unix(0, 0)}
}

func healthRow(host string) AlertRow {
	return AlertRow{ID: "hp-" + host, Title: "エージェント " + host + " ヘルス警告",
		Severity: 5, AgentID: host, CreatedAt: time.Unix(0, 0)}
}

func detectionRow(id, title, agent string) AlertRow {
	return AlertRow{ID: id, RuleID: "r-" + title, Title: title,
		Severity: 6, AgentID: agent, CreatedAt: time.Unix(0, 0)}
}

// TestTotalCheckIgnoresHarnessSwing is the reason the total check moved off the
// run total, and it fails on the previous implementation.
//
// Both runs contain the SAME detection content. They differ only in whether the
// rig's health alert fired alongside the offline one — measured on three runs of
// the same 20-agent manifest, the harness share was 40, then 20, then 36 alerts.
// Comparing the run total makes that swing look like a detection regression;
// comparing the detection-derived rate does not.
func TestTotalCheckIgnoresHarnessSwing(t *testing.T) {
	hosts := []string{"fpsim-wks-0001", "fpsim-wks-0002", "fpsim-dev-0003"}

	detection := []AlertRow{
		detectionRow("d1", "[SIGMA] 疑わしいPowerShell実行", hosts[0]),
		detectionRow("d2", "[SIGMA] 疑わしいPowerShell実行", hosts[1]),
	}

	// baseline: offline only. current: offline + health, same detection content.
	var base, cur []AlertRow
	base = append(base, detection...)
	cur = append(cur, detection...)
	for _, h := range hosts {
		base = append(base, offlineRow(h))
		cur = append(cur, offlineRow(h), healthRow(h))
	}

	baseline := scorecardOf(t, 1, base...)
	current := scorecardOf(t, 1, cur...)

	// The premise: the run total really did get worse. If this ever stops being
	// true the test below is vacuous, so assert it rather than assume it.
	if !(current.Rate > baseline.Rate) {
		t.Fatalf("premise broken: the run total did not increase (%.2f → %.2f)",
			baseline.Rate, current.Rate)
	}
	if current.DetectionRate != baseline.DetectionRate {
		t.Fatalf("premise broken: detection content differs (%.2f vs %.2f)",
			baseline.DetectionRate, current.DetectionRate)
	}

	// Tolerance 0 on every knob: nothing here is suppressed by a floor.
	if regs := CompareBaseline(current, baseline, 0, 0, 0); len(regs) != 0 {
		for _, r := range regs {
			t.Errorf("ハーネス由来の増加でゲートが落ちました: %s", r.Message)
		}
	}
}

// TestTotalCheckCatchesDetectionRegressionHiddenByHarnessDrop is the other
// direction, and it also fails on the previous implementation.
//
// Detection content gets worse while the rig happens to raise fewer alerts, so
// the RUN TOTAL improves. Gating the total would call this an improvement.
func TestTotalCheckCatchesDetectionRegressionHiddenByHarnessDrop(t *testing.T) {
	hosts := []string{"fpsim-wks-0001", "fpsim-wks-0002", "fpsim-dev-0003"}

	var base, cur []AlertRow
	// baseline: 2 detection alerts + offline & health per host (6 harness).
	base = append(base,
		detectionRow("b1", "[SIGMA] 疑わしいPowerShell実行", hosts[0]),
		detectionRow("b2", "[SIGMA] 疑わしいPowerShell実行", hosts[1]),
	)
	for _, h := range hosts {
		base = append(base, offlineRow(h), healthRow(h))
	}
	// current: 4 detection alerts (worse) + offline only (3 harness).
	cur = append(cur,
		detectionRow("c1", "[SIGMA] 疑わしいPowerShell実行", hosts[0]),
		detectionRow("c2", "[SIGMA] 疑わしいPowerShell実行", hosts[1]),
		detectionRow("c3", "[SIGMA] 疑わしいPowerShell実行", hosts[2]),
		detectionRow("c4", "[SIGMA] 疑わしいPowerShell実行", "fpsim-dev-0004"),
	)
	for _, h := range hosts {
		cur = append(cur, offlineRow(h))
	}

	baseline := scorecardOf(t, 1, base...)
	current := scorecardOf(t, 1, cur...)

	if !(current.Rate < baseline.Rate) {
		t.Fatalf("premise broken: the run total did not improve (%.2f → %.2f)",
			baseline.Rate, current.Rate)
	}

	// ruleTol is set wide enough to silence the per-rule and family passes, so
	// only the total check can report this. Without that the test would pass for
	// the wrong reason on the old code too.
	regs := CompareBaseline(current, baseline, 0, 10_000, 0)
	var total *Regression
	for i := range regs {
		if regs[i].Scope == totalRow {
			total = &regs[i]
		}
	}
	if total == nil {
		t.Fatalf("検知コンテンツの悪化が見逃されました (実行総量は改善している): %+v", regs)
	}
	if total.Now <= total.Was {
		t.Errorf("報告された数字が検知由来になっていません: %.2f → %.2f", total.Was, total.Now)
	}
}

// TestHarnessRowsAreNotGatedPerRule pins the per-rule and family passes.
//
// A harness row's rate doubles when the health alert fires, and at a larger
// fleet that swing clears both -rule-tol and -new-rule-floor. Today the floor
// happens to hide it; the exclusion is what actually makes it not a verdict.
func TestHarnessRowsAreNotGatedPerRule(t *testing.T) {
	var hosts []string
	for i := 0; i < 12; i++ {
		hosts = append(hosts, "fpsim-wks-"+strconv.Itoa(i))
	}

	var base, cur []AlertRow
	base = append(base, detectionRow("d1", "[SIGMA] 疑わしいPowerShell実行", hosts[0]))
	cur = append(cur, detectionRow("d1", "[SIGMA] 疑わしいPowerShell実行", hosts[0]))
	for _, h := range hosts {
		base = append(base, offlineRow(h))
		cur = append(cur, offlineRow(h), healthRow(h))
	}

	baseline := scorecardOf(t, 0.05, base...) // small host-days ⇒ large rates
	current := scorecardOf(t, 0.05, cur...)

	regs := CompareBaseline(current, baseline, 1e9, 0, 0)
	for _, r := range regs {
		if strings.Contains(r.Scope, "エージェント") || strings.Contains(r.Message, "エージェント") {
			t.Errorf("ハーネス行がゲートの判定に入っています: %s", r.Message)
		}
	}
}

// TestReadCSVRecoversTheOriginSplit is what makes deriving the split from the
// rule rows safe instead of storing it in a new column.
//
// If the round trip ever disagreed, a baseline would be compared against a
// different definition of "detection-derived" than the run it is scoring.
func TestReadCSVRecoversTheOriginSplit(t *testing.T) {
	rows := harnessRows()
	// Host-days that do NOT land on the 4-decimal boundary host_days=%.4f
	// persists. With a 4-decimal-exact value the round trip is clean even when
	// quantise leaves DetectionRate alone, and this test would pass for the
	// wrong reason.
	sc := scorecardOf(t, 1.66722222, rows...)
	if sc.HarnessAlerts == 0 {
		t.Fatal("premise broken: the fixture has no harness alerts")
	}

	var buf strings.Builder
	if err := WriteCSV(&buf, sc); err != nil {
		t.Fatalf("WriteCSV: %v", err)
	}
	got, err := ReadCSV(strings.NewReader(buf.String()))
	if err != nil {
		t.Fatalf("ReadCSV: %v", err)
	}

	if got.HarnessAlerts != sc.HarnessAlerts {
		t.Errorf("HarnessAlerts %d != %d", got.HarnessAlerts, sc.HarnessAlerts)
	}
	if got.DetectionAlerts != sc.DetectionAlerts {
		t.Errorf("DetectionAlerts %d != %d", got.DetectionAlerts, sc.DetectionAlerts)
	}
	// The counts must round-trip EXACTLY — they are integers and nothing about
	// the CSV loses them.
	//
	// The rates are compared at the precision the CSV persists, not raw: the live
	// run divides by full-precision host-days and the baseline by the 4-decimal
	// value the TOTAL row stores, so the raw figures legitimately differ in the
	// second decimal. quantise is what closes that, and comparing raw here would
	// be asserting something the format cannot deliver.
	if quantise(got).DetectionRate != quantise(sc).DetectionRate {
		t.Errorf("DetectionRate at persisted precision: %.2f != %.2f",
			quantise(got).DetectionRate, quantise(sc).DetectionRate)
	}
	if roundRate(got.DetectionRate) == roundRate(sc.DetectionRate) {
		t.Fatal("premise broken: the fixture's host-days round-trip exactly, so this " +
			"test would pass even if quantise left DetectionRate alone")
	}

	// And the scorecard must still compare equal to its own serialised form —
	// the property TestCompareBaselineAgainstOwnCSVIsClean guards for the total.
	if regs := CompareBaseline(sc, got, 0, 0, 0); len(regs) != 0 {
		t.Errorf("同一実行が退行として報告されました: %+v", regs)
	}
}

// TestCommittedBaselineCarriesADetectionRate guards the real file, since that is
// what the gate reads. A baseline whose detection rate came back 0 would make
// every run look like a regression against a zero floor.
func TestCommittedBaselineCarriesADetectionRate(t *testing.T) {
	path := filepath.Join("..", "..", "..", "docs", "results", "baseline_fp_soak.csv")
	f, err := os.Open(path) // #nosec G304 -- fixed repo-relative path, test-only
	if err != nil {
		t.Fatalf("ベースラインを開けませんでした: %v", err)
	}
	defer func() { _ = f.Close() }()

	sc, err := ReadCSV(f)
	if err != nil {
		t.Fatalf("ベースラインがパースできません: %v", err)
	}
	if sc.DetectionRate <= 0 {
		t.Fatalf("ベースラインの検知コンテンツ由来レートが %v です — ゲートの比較対象が 0 になり、"+
			"どの実行も退行に見えます", sc.DetectionRate)
	}
	if sc.DetectionAlerts+sc.HarnessAlerts != sc.TotalAlerts {
		t.Errorf("内訳 %d + %d が TOTAL %d と一致しません",
			sc.DetectionAlerts, sc.HarnessAlerts, sc.TotalAlerts)
	}
	if sc.HarnessAlerts == 0 {
		t.Error("ベースラインにハーネス由来の行が 1 件もありません — " +
			"isHarnessArtifact の照合が実ファイルに当たっていない可能性があります")
	}
}

// TestHarnessTitlesDoNotFormFamilies pins why compareFamilies needs no harness
// exclusion of its own — and is the tripwire if that stops being true.
//
// I first added such an exclusion, with a comment claiming the rig would be the
// largest family in every run at a tolerance of ruleTol*sqrt(20). That was wrong,
// and removing the exclusion broke no test, which is how it was caught. Measured
// on the committed baseline: 40 harness rows produce 40 DISTINCT families, none
// with more than one title, because familyKeyRe folds only quoted strings and
// IPv4 addresses — neither appears in "エージェントオフライン: fpsim-wks-0001".
// compareFamilies skips single-title families as already covered per-title, so
// the per-title exclusion is the whole story.
//
// If familyKey is ever widened (a host-suffix or digit pattern would do it),
// harness rows WILL fold into one or two large families, and then the family
// pass needs the same exclusion the per-title pass has. This test fails first.
func TestHarnessTitlesDoNotFormFamilies(t *testing.T) {
	titles := []string{
		"エージェントオフライン: fpsim-wks-0001",
		"エージェントオフライン: fpsim-wks-0002",
		"エージェント fpsim-bkp-0000 ヘルス警告",
		"エージェント fpsim-dev-0002 ヘルス警告",
	}
	seen := map[string]int{}
	for _, title := range titles {
		if !isHarnessArtifact(title) {
			t.Fatalf("premise broken: %q is not classified as harness", title)
		}
		seen[familyKey(title)]++
	}
	for k, n := range seen {
		if n > 1 {
			t.Errorf("ハーネスのタイトルが 1 つのファミリ %q に %d 件畳まれました — "+
				"compareFamilies にも r.Harness の除外が必要です", k, n)
		}
	}
	if len(seen) != len(titles) {
		t.Errorf("ファミリ数 %d がタイトル数 %d と一致しません", len(seen), len(titles))
	}
}

// TestEngineTitledAlertsAreNeverHarness pins the guard that keeps a detection
// rule out of the harness bucket.
//
// The stakes changed when the gate started excluding harness rows: before, a
// misclassified rule still moved the gated sc.Rate, so the damage was a wrong
// line in the markdown breakdown. Now the exclusion applies to BOTH the total
// and the per-rule check, so a rule that lands in this bucket is gated by
// nothing at all — the silent direction.
func TestEngineTitledAlertsAreNeverHarness(t *testing.T) {
	// Titles that would match the prefix/suffix rules but carry an engine tag.
	for _, title := range []string{
		"[SIGMA] エージェントオフライン: fpsim-wks-0001",
		"[BEHAVIORAL] エージェント fpsim-wks-0001 ヘルス警告",
		"[HEURISTIC] 監視対象のヘルス警告",
	} {
		if isHarnessArtifact(title) {
			t.Errorf("検知エンジンの題がハーネスに落ちました —— どのゲートにも掛からなくなります: %q", title)
		}
	}

	// And the real harness titles still classify, or the exclusion stops working
	// and the rig's jitter comes back into the gate.
	for _, title := range []string{
		"エージェントオフライン: fpsim-wks-0001",
		"エージェント fpsim-bkp-0000 ヘルス警告",
	} {
		if !isHarnessArtifact(title) {
			t.Errorf("ハーネスの題が分類されません: %q", title)
		}
	}
}

// TestBaselineWithoutHostDaysIsRefused covers a property the gate lost when the
// total check moved to DetectionRate.
//
// The old comparison read the rate column the CSV persists, so a TOTAL row with
// no host_days= only spoiled the display. DetectionRate is DERIVED from it, and
// perThousandHostDays returns 0 for a non-positive denominator — so a baseline
// missing that field silently becomes "0.00", and every unchanged run reads as a
// regression from zero. Refuse it at read time instead, where the message can
// say which file and why.
func TestBaselineWithoutHostDaysIsRefused(t *testing.T) {
	dir := t.TempDir()

	write := func(name, totalRow string) string {
		p := filepath.Join(dir, name)
		body := strings.Join(csvHeader, ",") + "\n" + totalRow + "\n" +
			"(no-rule-id),[Sigma] 何か,5,5,5,T1059,office-pc,3000.00\n"
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("%v", err)
		}
		return p
	}

	bad := write("no-host-days.csv", "TOTAL,,5,,5,,agents=20,3000.00")
	if _, err := readBaselineFile(bad); err == nil {
		t.Error("host_days の無いベースラインが受理されました — " +
			"検知由来レートが 0 になり、どの実行も退行に見えます")
	}

	// The same file WITH host_days must still be accepted, or the guard is just
	// rejecting everything.
	good := write("ok.csv", "TOTAL,,5,,5,host_days=1.6667,agents=20,3000.00")
	if _, err := readBaselineFile(good); err != nil {
		t.Errorf("正しいベースラインが拒否されました: %v", err)
	}
}

// TestRegressionHeadlineCountsOnlyDetectionRules pins the denominator of the
// figure quoted next to DetectionAlerts. sc.Rules holds one row per simulated
// host for the rig, so using its length mixes two populations in one sentence —
// the exact defect this change set is about.
func TestRegressionHeadlineCountsOnlyDetectionRules(t *testing.T) {
	sc := scorecardOf(t, 1, harnessRows()...)
	if sc.HarnessAlerts == 0 {
		t.Fatal("premise broken: the fixture has no harness rows")
	}
	got, all := detectionRuleCount(sc), len(sc.Rules)
	if got >= all {
		t.Fatalf("ハーネス行が除かれていません: %d / 全 %d 行", got, all)
	}
	want := 0
	for _, r := range sc.Rules {
		if !r.Harness {
			want++
		}
	}
	if got != want {
		t.Errorf("検知由来のルール数 %d != %d", got, want)
	}
}

// TestGateLogsTheFigureItJudgedOn keeps the printed comparison and the verdict
// in the same precision.
//
// CompareBaseline quantises both sides before deciding, so printing the raw
// rates can put "100797.98 → 100799.37 (許容 +0.00)" directly above "✅ 退行なし".
// A log that disagrees with its own verdict is worse than no log.
func TestGateLogsTheFigureItJudgedOn(t *testing.T) {
	dir := t.TempDir()
	base := scorecardOf(t, 1.6667, harnessRows()...)
	path := filepath.Join(dir, "baseline.csv")
	f, err := os.Create(path) // #nosec G304 -- t.TempDir
	if err != nil {
		t.Fatalf("%v", err)
	}
	if err := WriteCSV(f, base); err != nil {
		t.Fatalf("%v", err)
	}
	_ = f.Close()

	// Full-precision host-days: the live run's raw DetectionRate differs from the
	// baseline's, which is derived from the 4-decimal value the CSV stores.
	cur := scorecardOf(t, 1.66722222, harnessRows()...)
	if roundRate(cur.DetectionRate) == roundRate(base.DetectionRate) {
		t.Fatal("premise broken: raw rates already agree, so this test cannot " +
			"tell a quantised log from a raw one")
	}

	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	if code := gate(cur, path, 0, 0, 0, 0); code != 0 {
		t.Fatalf("premise broken: this pair must pass the gate, got exit %d\n%s", code, buf.String())
	}

	out := buf.String()
	raw := fmt.Sprintf("%.2f", cur.DetectionRate)
	quantised := fmt.Sprintf("%.2f", quantise(cur).DetectionRate)
	if raw == quantised {
		t.Fatal("premise broken: raw and quantised print identically")
	}
	if strings.Contains(out, raw) {
		t.Errorf("判定に使っていない生値がログに出ています (%s):\n%s", raw, out)
	}
	if !strings.Contains(out, quantised) {
		t.Errorf("判定に使った値 (%s) がログにありません:\n%s", quantised, out)
	}
}

// TestRegressionHeadlineUsesTheDetectionDenominator exercises the call site, not
// just the helper.
//
// The first version of this test only checked detectionRuleCount() directly, and
// reverting the annotate() call to len(sc.Rules) broke nothing — the guard was
// unverified where it mattered. Assert on what the gate actually prints.
func TestRegressionHeadlineUsesTheDetectionDenominator(t *testing.T) {
	dir := t.TempDir()

	// Baseline: harness rows only, so every detection rule below is "new".
	var baseRows []AlertRow
	for _, h := range []string{"fpsim-wks-0001", "fpsim-wks-0002", "fpsim-dev-0003"} {
		baseRows = append(baseRows, offlineRow(h), healthRow(h))
	}
	base := scorecardOf(t, 1.6667, baseRows...)

	path := filepath.Join(dir, "baseline.csv")
	f, err := os.Create(path) // #nosec G304 -- t.TempDir
	if err != nil {
		t.Fatalf("%v", err)
	}
	if err := WriteCSV(f, base); err != nil {
		t.Fatalf("%v", err)
	}
	_ = f.Close()

	// Current: the same harness rows plus two detection rules — a regression.
	cur := scorecardOf(t, 1.6667, append(append([]AlertRow{}, baseRows...),
		detectionRow("d1", "[SIGMA] 疑わしいPowerShell実行", "fpsim-wks-0001"),
		detectionRow("d2", "[BEHAVIORAL] RDPブルートフォース検知", "fpsim-wks-0002"),
	)...)

	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	if code := gate(cur, path, 0, 0, 0, 0); code == 0 {
		t.Fatalf("premise broken: this pair must fail the gate\n%s", buf.String())
	}

	out := buf.String()
	want := fmt.Sprintf("(%d ルール)", detectionRuleCount(cur))
	all := fmt.Sprintf("(%d ルール)", len(cur.Rules))
	if want == all {
		t.Fatal("premise broken: the fixture has no harness rows, so the two " +
			"denominators are identical and this test cannot tell them apart")
	}
	if !strings.Contains(out, want) {
		t.Errorf("見出しが検知由来のルール数 %s を出していません:\n%s", want, out)
	}
	if strings.Contains(out, all) {
		t.Errorf("見出しがハーネス込みのルール数 %s を出しています —— "+
			"件数は検知由来なので母集団が食い違います:\n%s", all, out)
	}
}
