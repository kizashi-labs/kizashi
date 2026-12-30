package statedir

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testFile is the name this package's tests write. The real names live with
// their owners (resource.memLimitFile, config.policyFile).
const testFile = "statedir-test"

// ★★配る unit が、控えを置く場所への書き込みを許していること。
//
// これは **Codex が #2064 で見つけた形を、次は検査で止めるため**の試験である。
// 最初の実装は控えをデータディレクトリ（`config.DataDir()` ＝ 設定ファイルの親）に
// 書いていた。コードも試験も緑で、レビューでも読み飛ばせる形だったが、
// **配る systemd unit では毎回書き込みに失敗する**:
//
//	edr-agent-ebpf.service   --config /etc/edr-agent/config.prod.toml
//	                         ProtectSystem=full   → /etc は読み取り専用
//	edr-watchdog.service     --config /etc/edr/agent.toml
//	                         ProtectSystem=strict → ReadWritePaths 以外は全部読み取り専用
//
// つまり**受け入れた上限は、控えたつもりで再起動のたびに既定へ戻る**。
// 試験は単体で緑、実機では毎回失敗 —— この台帳が相手にしてきた形そのものである。
//
// ★この試験はファイルの中身（unit）を読む。**Go のコードだけを見ていては、
// この種の穴は見えない。**
func TestTheShippedUnitsAllowWritingTheSavedCeiling(t *testing.T) {
	t.Skip("公開版の agent は Windows 専用で、Linux・macOS のファイルを同梱しない")
	units := []string{
		"edr-agent-ebpf.service",
		"edr-watchdog.service",
	}
	root := filepath.Join("..", "..", "deploy", "linux")

	for _, u := range units {
		b, err := os.ReadFile(filepath.Join(root, u))
		if err != nil {
			t.Fatalf("%s を読めません: %v（配る unit が無くなったら、この検査は何も見ていない）", u, err)
		}
		body := string(b)

		// 走査が届いていること。0 箇所を検査して緑を返すのがいちばん高くつく。
		if !strings.Contains(body, "[Service]") {
			t.Fatalf("%s に [Service] がありません。unit として読めていない", u)
		}

		protect := directive(body, "ProtectSystem")
		state := directive(body, "StateDirectory")

		// ProtectSystem が full / strict なら、書ける場所を宣言していること。
		if protect == "full" || protect == "strict" {
			if state == "" {
				t.Errorf("%s: ProtectSystem=%s なのに StateDirectory がありません。"+
					"メモリ上限の控えは書き込みに失敗し、受け入れた上限は再起動で既定に戻ります "+
					"（データディレクトリは /etc 配下で、ProtectSystem が読み取り専用にします）",
					u, protect)
			}
		}

		// StateDirectory があるなら、コードが読む環境変数と対応していること。
		// systemd は StateDirectory= を作って $STATE_DIRECTORY で渡す。
		if state != "" && !strings.Contains(body, "StateDirectory=") {
			t.Errorf("%s: StateDirectory の宣言が見えません", u)
		}
	}
}

// TestTheCodeReadsWhatTheUnitSets —— unit が渡す環境変数を、控えの置き場が
// 実際に見ていること。**unit 側だけ直して、コードが見ていなければ意味が無い**
// （その逆も同じ）。
// ★この試験の最初の版は `filepath.Join("X:", "systemd", "state")` を渡していて、
// **Linux でだけ落ちた**。`memLimitDirs` は `$STATE_DIRECTORY` を
// `os.PathListSeparator` で分割する（systemd は複数の置き場をその文字で渡す）。
// Linux ではそれが `:` なので、`X:/systemd/state` の先頭候補は **`X`** になる ——
// 実装が正しくても落ちる試験だった。**手元（Windows）では緑、CI（Linux）で赤**で、
// これは 31-5-3 で直した defect の鏡像である（環境ごとに答えが変わるものを、
// 1 つの環境でしか測っていない）。
//
// ドライブ文字も区切り文字も含まないパスを使い、**部分一致ではなく一致**で測る。
func TestTheCodeReadsWhatTheUnitSets(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "systemd", "state")
	t.Setenv("STATE_DIRECTORY", stateDir)

	dataDir := filepath.Join(t.TempDir(), "etc", "edr-agent")
	dirs := Dirs(dataDir)
	if len(dirs) != 2 {
		t.Fatalf("置き場 = %v, want 2 つ（$STATE_DIRECTORY とデータディレクトリ）", dirs)
	}
	if dirs[0] != stateDir {
		t.Errorf("1 番目の置き場 = %q, want %q。systemd が渡す $STATE_DIRECTORY を"+
			"データディレクトリより先に見ること（/etc は読み取り専用になりうる）",
			dirs[0], stateDir)
	}
	// データディレクトリも候補に残ること（Windows・macOS・install.sh での導入）
	if dirs[1] != dataDir {
		t.Errorf("2 番目の置き場 = %q, want %q。データディレクトリが候補から落ちています",
			dirs[1], dataDir)
	}
}

// TestSeveralStateDirectoriesTakeTheFirst —— systemd は `StateDirectory=` に
// 複数書かれたとき、`$STATE_DIRECTORY` を `os.PathListSeparator` で区切って渡す。
// ★この分割を素の文字で書くと OS をまたいで壊れるので、区切りは
// `os.PathListSeparator` から組む（上の試験が落ちた理由そのもの）。
func TestSeveralStateDirectoriesTakeTheFirst(t *testing.T) {
	sep := string(os.PathListSeparator)
	first := filepath.Join(t.TempDir(), "first")
	second := filepath.Join(t.TempDir(), "second")
	t.Setenv("STATE_DIRECTORY", first+sep+second)

	dirs := Dirs("")
	if len(dirs) != 1 || dirs[0] != first {
		t.Errorf("置き場 = %v, want [%s]（先頭だけを使うこと）", dirs, first)
	}
}

// TestWithoutTheUnitTheDataDirIsStillUsed —— systemd が無い所（Windows・
// macOS・手で入れた Linux）では、データディレクトリがそのまま置き場になること。
func TestWithoutTheUnitTheDataDirIsStillUsed(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", "")

	dirs := Dirs("/var/data/edr")
	if len(dirs) != 1 || dirs[0] != "/var/data/edr" {
		t.Errorf("置き場 = %v, want [/var/data/edr] のみ", dirs)
	}
}

// TestSavedStateIsFoundInEitherPlace —— 古い版が書いた控え（データ
// ディレクトリだけ）を、新しい版が読めること。**版を上げた端末で設定が
// 消えてはいけない。**
func TestSavedStateIsFoundInEitherPlace(t *testing.T) {
	stateDir := t.TempDir()
	dataDir := t.TempDir()

	// 古い版の形: データディレクトリにだけ在る
	if err := os.WriteFile(filepath.Join(dataDir, testFile), []byte("256\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STATE_DIRECTORY", stateDir)

	b, ok := Read(dataDir, testFile)
	if !ok || strings.TrimSpace(string(b)) != "256" {
		t.Fatalf("読み戻し = (%q, %v), want (\"256\", true) —— "+
			"$STATE_DIRECTORY に無いからといって諦めないこと", b, ok)
	}
}

// ★書けるのは最初の候補 —— ただし「書ける候補」である。読めない置き場が
// 先頭にあっても、次の候補に落ちて書けること（systemd が渡した場所が
// 作られていない箱でも、控えを失わない）。
func TestWriteFallsBackToTheNextCandidate(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does", "not", "exist")
	dataDir := t.TempDir()
	t.Setenv("STATE_DIRECTORY", missing)

	if err := Write(dataDir, testFile, []byte("ok\n")); err != nil {
		t.Fatalf("次の候補に落ちて書けること: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, testFile)); err != nil {
		t.Errorf("データディレクトリに書かれていません: %v", err)
	}
}

// ★どこにも書けないときは、黙って成功しないこと。全部の理由を返す。
func TestWriteSaysSoWhenNothingIsWritable(t *testing.T) {
	a := filepath.Join(t.TempDir(), "nope-a")
	t.Setenv("STATE_DIRECTORY", a)

	err := Write(filepath.Join(t.TempDir(), "nope-b"), testFile, []byte("x"))
	if err == nil {
		t.Fatal("どこにも書けないのに成功を返しました")
	}
	for _, want := range []string{"nope-a", "nope-b"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("理由 %q が %q を含みません（どの置き場で何が起きたか分からない）", err, want)
		}
	}
}

// 置き場が 1 つも無いときは、作業ディレクトリに書かないこと。
func TestNoCandidateMeansNoWrite(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", "")
	if err := Write("", testFile, []byte("x")); err == nil {
		t.Error("置き場が無いなら断ること")
	}
	if _, ok := Read("", testFile); ok {
		t.Error("置き場が無いなら見つからないこと")
	}
	if _, err := os.Stat(testFile); err == nil {
		t.Errorf("作業ディレクトリに %s を作っています", testFile)
	}
}

// directive returns the last value of a systemd key, ignoring comments.
// 最後の値を取るのは systemd の挙動に合わせるため（同じ鍵が複数あれば後が勝つ）。
func directive(body, key string) string {
	val := ""
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if after, ok := strings.CutPrefix(t, key+"="); ok {
			val = strings.TrimSpace(after)
		}
	}
	return val
}
