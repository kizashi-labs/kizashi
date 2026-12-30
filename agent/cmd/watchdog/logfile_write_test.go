package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// **ファイルに実際にバイトが載ること。**
//
// 前の修正 (io.MultiWriter → logging.BestEffort) は
// `internal/logging/nomultiwriter_test.go` で「MultiWriter を書き戻さないこと」
// だけを守っていました。**書き先に本当に届いているかは、誰も検査して
// いませんでした。** そこが 2026-09-16 にすり抜けた穴です。
//
// ここでは Windows サービスの条件そのもの ——「stdout が無効なハンドル」——
// を作って、それでもファイルに行が残ることを確かめます。閉じた *os.File への
// Write は EBADF を返すので、サービス配下の os.Stdout と同じ振る舞いです。
func TestWatchdogLogGetsBytesWhenStdoutIsDead(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	cfg := writeConfigPointingAt(t, root, filepath.Join(logs, "agent.log"))

	restore := breakStdout(t)
	defer restore()

	closer, dir := setupFileLogger(cfg)
	if closer == nil {
		t.Fatal("ログを開けませんでした（stdout が無効なだけで諦めています）")
	}
	defer closer.Close()
	if dir != logs {
		t.Fatalf("書き先のディレクトリが違います: %q, want %q", dir, logs)
	}

	slog.Info("この行がファイルに残らなければ、症状そのものです")

	body := readLog(t, filepath.Join(logs, WatchdogLogName))
	if len(body) == 0 {
		t.Fatal("**watchdog.log が「存在してサイズ 0」です。** " +
			"stdout が無効なだけでファイルへの書き込みが落ちています")
	}
	if !strings.Contains(body, "ウォッチドッグのログファイルを開きました") {
		t.Errorf("開いたことを記す行がファイルにありません:\n%s", body)
	}
	if !strings.Contains(body, "症状そのものです") {
		t.Errorf("SetDefault 後のログがファイルに届いていません:\n%s", body)
	}
}

// 開けなかった候補で止まらず、書ける場所まで降りること。
//
// **「開けなかった」を報せる相手がログしかないと、そこで詰みます。** 1 番目の
// 候補が使えない端末では、2 番目（自分の実行ファイルの隣）に落ちます。
func TestFallsBackWhenTheConfiguredDirCannotBeOpened(t *testing.T) {
	root := t.TempDir()
	// **ディレクトリになれない場所**を指させます。root で走る CI でも確実に
	// 失敗させるため、パーミッションではなく「親が通常ファイル」を使います。
	blocker := filepath.Join(root, "blocked")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	cfg := writeConfigPointingAt(t, root, filepath.Join(blocker, "logs", "agent.log"))

	restore := breakStdout(t)
	defer restore()

	closer, dir := setupFileLogger(cfg)
	if closer == nil {
		t.Fatal("1 番目の候補が開けないだけでログを捨てています")
	}
	defer closer.Close()
	if dir == "" || strings.HasPrefix(dir, blocker) {
		t.Fatalf("開けない場所を書き先として返しています: %q", dir)
	}
	// 落ちた先を散らかしたままにしません。
	defer os.Remove(filepath.Join(dir, WatchdogLogName))

	if body := readLog(t, filepath.Join(dir, WatchdogLogName)); len(body) == 0 {
		t.Fatalf("退避先 %q も 0 バイトです", dir)
	}
}

// 「開けた」と「書けた」は別。0 バイトのまま返さないこと。
func TestConfirmLogIsWrittenRejectsAnEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), WatchdogLogName)
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if err := confirmLogIsWritten(path); err == nil {
		t.Error("0 バイトのファイルを「書けている」と答えています。" +
			"**これを見逃したのが 2026-09-01 と 2026-09-16 の症状です**")
	}
	if err := os.WriteFile(path, []byte("{}\n"), 0o640); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if err := confirmLogIsWritten(path); err != nil {
		t.Errorf("書けているファイルを弾いています: %v", err)
	}
}

// 子の出力は watchdog.log と同じディレクトリに置くこと。
//
// **片方だけ別の場所に落ちると、いちばん読み解きにくい形になります** ——
// 「watchdog.log は在るのに agent-stderr.log が無い」。
func TestAgentOutputSitsNextToTheWatchdogLog(t *testing.T) {
	dir := t.TempDir()
	c := setupAgentOutput(dir)
	if c == nil {
		t.Fatal("エージェントの出力先を開けませんでした")
	}
	defer c.Close()
	if _, err := os.Stat(filepath.Join(dir, AgentOutputName)); err != nil {
		t.Errorf("%s が watchdog.log の隣にありません: %v", AgentOutputName, err)
	}

	// 書き先が決まらなかったときに、作業ディレクトリへ散らかさないこと。
	if c := setupAgentOutput(""); c != nil {
		c.Close()
		t.Error("書き先が空でも開いています（意図しない場所にファイルが増えます）")
	}
}

// `--log-path` が、ログを読まずに「どのファイルを読めばいいか」を答えること。
//
// **これが無い間、その問いに答えられるのはログファイル自身だけでした。**
func TestLogPathPrintsTheFilesTheServiceWrites(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	cfg := writeConfigPointingAt(t, root, filepath.Join(logs, "agent.log"))

	var out strings.Builder
	printLogPaths(cfg, &out)
	got := out.String()

	for _, want := range []string{
		filepath.Join(logs, WatchdogLogName),
		filepath.Join(logs, AgentOutputName),
	} {
		if !strings.Contains(got, want) {
			t.Errorf("--log-path が %q を答えていません:\n%s", want, got)
		}
	}
	// 1 行目は通常使われる場所であること（候補の羅列で終わらせない）。
	first := strings.SplitN(got, "\n", 2)[0]
	if !strings.Contains(first, filepath.Join(logs, WatchdogLogName)) {
		t.Errorf("1 行目が通常の書き先ではありません: %q", first)
	}
}

// ─── helpers ──────────────────────────────────────────────────

func writeConfigPointingAt(t *testing.T, root, agentLog string) string {
	t.Helper()
	cfg := filepath.Join(root, "agent.toml")
	body := "[logging]\nfile = '" + agentLog + "'\n"
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	return cfg
}

// breakStdout replaces os.Stdout with a handle that fails every write —
// **Windows サービス配下の os.Stdout と同じ状態**です。
func breakStdout(t *testing.T) func() {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "dead-stdout")
	if err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	saved := os.Stdout
	savedLogger := slog.Default()
	os.Stdout = f // 閉じ済み: Write は必ず失敗する
	return func() {
		os.Stdout = saved
		slog.SetDefault(savedLogger)
	}
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}
	return string(b)
}

// どの候補でも「開けたが 1 バイトも載らない」とき、ログが stderr に残ること。
//
// setupFileLogger は開いた直後に既定のロガーを「stdout とファイル」へ差し替え、
// 書けたかはその後で確かめます。**差し替えたまま次の候補へ進むと**、全候補が
// この形で終わったときに残るのは「stdout と閉じたファイル」のロガーです。
// macOS の .pkg は stdout を /dev/null に捨てるので、ログが 1 行も残りません。
// 「存在してサイズ 0」は 2026-09-01 に実際に起きた形です。
func TestLogsGoToStderrWhenNoCandidateTakesBytes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("/dev/null への symlink を作れないため")
	}
	dir := t.TempDir()
	// 開けるが、書いても大きさが 0 のまま（confirmLogIsWritten が弾く）。
	if err := os.Symlink(os.DevNull, filepath.Join(dir, WatchdogLogName)); err != nil {
		t.Skipf("symlink を作れません: %v", err)
	}
	orig := logDirCandidatesFn
	logDirCandidatesFn = func(string) []string { return []string{dir} }
	defer func() { logDirCandidatesFn = orig }()
	defer slog.SetDefault(slog.Default())

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	origStderr := os.Stderr
	os.Stderr = w
	closer, _ := setupFileLogger("unused")
	slog.Info("この行は stderr に残るはずです")
	os.Stderr = origStderr
	_ = w.Close()
	if closer != nil {
		closer.Close()
		t.Fatal("0 バイトのままのファイルを書き先として返しています")
	}
	out, _ := io.ReadAll(r)
	if !strings.Contains(string(out), "stderr に残るはずです") {
		t.Errorf("全候補が書けないとき、ログが stderr に出ていません（stdout を捨てる構成では 1 行も残りません）:\n%s", out)
	}
}

// どの候補も開けなかったとき・候補が 1 つも無いときも、書けなかったときと同じ
// JSON で stderr に出ること。
//
// この 2 つの経路では SetDefault が一度も呼ばれないので、放っておくと Go 既定の
// テキスト形式が残ります。stderr を読む側から見ると、同じ「ファイルに書けなかった」
// 状態なのに、出る形式が理由で変わることになります。
func TestLogsGoToStderrAsJSONWhenNoCandidateOpens(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	for name, candidates := range map[string][]string{
		// 親が通常ファイルなので、root で走っても開けません。
		"開けない候補だけ": {filepath.Join(blocker, "logs")},
		"候補が無い":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			orig := logDirCandidatesFn
			logDirCandidatesFn = func(string) []string { return candidates }
			defer func() { logDirCandidatesFn = orig }()
			defer slog.SetDefault(slog.Default())

			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			origStderr := os.Stderr
			os.Stderr = w
			closer, _ := setupFileLogger("unused")
			slog.Info("ファイルを持てないときの行")
			os.Stderr = origStderr
			_ = w.Close()
			if closer != nil {
				closer.Close()
				t.Fatal("開けない場所を書き先として返しています")
			}
			out, _ := io.ReadAll(r)
			if !strings.Contains(string(out), `"msg":"ファイルを持てないときの行"`) {
				t.Errorf("ログが JSON で stderr に出ていません:\n%s", out)
			}
		})
	}
}
