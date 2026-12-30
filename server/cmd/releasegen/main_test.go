package main

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/signkey"
	"github.com/edr-platform/server/internal/signkey/signkeytest"
	"github.com/edr-platform/server/internal/updater"
)

// ★ **ここで使う鍵はすべてテストの中で作る使い捨て。** 本物の署名鍵を使わない
// こと。テストは本物の鍵を探しに行かない（--priv には必ず t.TempDir の中を渡す）。

// 子プロセスとして main() を走らせるための入口。**利用者が打つのと同じ main を、
// 端末の無い標準入力で動かす**ために使う。
const runMainEnv = "RELEASEGEN_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		var args []string
		if err := json.Unmarshal([]byte(os.Getenv(runMainEnv+"_ARGS")), &args); err != nil {
			panic(err)
		}
		os.Args = append([]string{"releasegen"}, args...)
		// 配れるかの判定（ベンダ公開鍵での検証）だけを通す。突き合わせ（--current）と
		// 終了コードの受け渡しは本物の main のまま見る。
		if os.Getenv(runMainEnv+"_CHECK_OK") == "1" {
			runCheckFn = func(io.Writer, string, string) int { return 0 }
		}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runMain は main() を子プロセスで走らせる。stdin は**パイプ**で、そこに
// パスフレーズを流し込む —— セッションや CI が署名を試みるときの形。
func runMain(t *testing.T, stdin string, args ...string) (exitCode int, stderr string) {
	t.Helper()
	a, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), runMainEnv+"=1", runMainEnv+"_ARGS="+string(a))
	cmd.Stdin = strings.NewReader(stdin)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), errBuf.String()
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, errBuf.String()
}

const testPass = "correct horse battery staple"

func encryptedKey(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	return signkeytest.EncryptedKey(t, testPass)
}

func plaintextKey(t *testing.T) string {
	t.Helper()
	return signkeytest.PlaintextKey(t)
}

// decryptForTest は、端末の代わりにテストがパスフレーズを渡して鍵を開く。
// **releasegen にはこの口が無い**（signkey.Terminal だけ）ことが要点で、
// ここはテストの中でしか使えない。
func decryptForTest(t *testing.T, path, pass string) (*ecdsa.PrivateKey, error) {
	t.Helper()
	return signkey.Load(path, func() ([]byte, error) { return []byte(pass), nil })
}

// signedDist は、署名済みの配布ディレクトリ（前回のリリース）を作る。
func signedDist(t *testing.T, priv *ecdsa.PrivateKey) string {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "edr-agent-linux-amd64"), []byte("BUILD"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := updater.BuildReleaseManifest(d, "1.4.2", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := updater.MarshalReleaseManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, updater.ReleaseManifestName), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := signManifest(d, priv, "alice"); err != nil {
		t.Fatal(err)
	}
	return d
}

type distSnapshot struct{ manifest, sig []byte }

func snapshot(t *testing.T, d string) distSnapshot {
	t.Helper()
	m, _ := os.ReadFile(filepath.Join(d, updater.ReleaseManifestName))
	s, _ := os.ReadFile(filepath.Join(d, updater.ReleaseManifestSigName))
	return distSnapshot{m, s}
}

// 失敗した署名は配布ディレクトリを変えないこと。release.json と .sig は組で
// しか意味が無く、片方だけ変わると**全端末が署名検証で更新を見送る**。
func assertUnchanged(t *testing.T, d string, before distSnapshot) {
	t.Helper()
	after := snapshot(t, d)
	if !bytes.Equal(before.manifest, after.manifest) {
		t.Error("release.json が書き換わっています（古い .sig と組が崩れ、全端末が更新を拒否します）")
	}
	if !bytes.Equal(before.sig, after.sig) {
		t.Error("release.json.sig が書き換わっています")
	}
}

// ─── 正しいパスフレーズで署名できる ─────────────────────────────────────────

func TestEncryptedKeyWithCorrectPassphraseSigns(t *testing.T) {
	path, k := encryptedKey(t)
	priv, err := decryptForTest(t, path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	d := signedDist(t, priv)
	got := snapshot(t, d)
	if err := license.VerifyDetachedWith(&k.PublicKey, got.manifest, strings.TrimSpace(string(got.sig))); err != nil {
		t.Fatalf(".sig が release.json と一致しません: %v", err)
	}
}

func TestWrongPassphraseIsRefused(t *testing.T) {
	path, _ := encryptedKey(t)
	if _, err := decryptForTest(t, path, testPass+"!"); err == nil {
		t.Fatal("誤ったパスフレーズで鍵が開いています")
	}
}

// ─── ★ 端末が無ければ署名できない（この修正の本体）──────────────────────────
//
// 利用者が打つのと同じ main() を、標準入力をパイプにして走らせる。パイプには
// **正しい**パスフレーズを流す。それでも署名できないこと、配布ディレクトリが
// 1 バイトも変わらないことを確かめる。セッション・CI・`echo pass |` は全部この形。

func TestNoTerminalCannotSign(t *testing.T) {
	path, _ := encryptedKey(t)
	priv, err := decryptForTest(t, path, testPass)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("--sign", func(t *testing.T) {
		d := signedDist(t, priv)
		before := snapshot(t, d)
		code, stderr := runMain(t, testPass+"\n", "--sign", d, "--priv", path, "--by", "session")
		if code == 0 {
			t.Fatalf("端末の無い実行で署名できています（stderr: %s）", stderr)
		}
		if !strings.Contains(stderr, "端末がありません") {
			t.Errorf("理由が端末の不在になっていません: %s", stderr)
		}
		assertUnchanged(t, d, before)
	})

	t.Run("--dir と --priv を同時に", func(t *testing.T) {
		d := signedDist(t, priv)
		before := snapshot(t, d)
		code, stderr := runMain(t, testPass+"\n", "--dir", d, "--version", "1.4.3", "--priv", path, "--by", "session")
		if code == 0 {
			t.Fatalf("端末の無い実行で署名できています（stderr: %s）", stderr)
		}
		if !strings.Contains(stderr, "端末がありません") {
			t.Errorf("理由が端末の不在になっていません: %s", stderr)
		}
		// 一覧の生成より前に止まる = release.json も書かない。
		assertUnchanged(t, d, before)
	})
}

// ─── ★ 平文の鍵は既定で拒否 ─────────────────────────────────────────────────

func TestPlaintextKeyIsRefusedByDefault(t *testing.T) {
	enc, _ := encryptedKey(t)
	priv, err := decryptForTest(t, enc, testPass)
	if err != nil {
		t.Fatal(err)
	}
	plain := plaintextKey(t)

	for _, args := range [][]string{
		{"--sign", "", "--priv", plain, "--by", "session"},
		{"--dir", "", "--version", "1.4.3", "--priv", plain, "--by", "session"},
	} {
		t.Run(args[0], func(t *testing.T) {
			d := signedDist(t, priv)
			args[1] = d
			before := snapshot(t, d)
			code, stderr := runMain(t, "", args...)
			if code == 0 {
				t.Fatalf("平文の鍵で署名できています（stderr: %s）", stderr)
			}
			if !strings.Contains(stderr, "暗号化されていません") {
				t.Errorf("理由が平文の拒否になっていません: %s", stderr)
			}
			assertUnchanged(t, d, before)
		})
	}
}

// --priv 無しの一覧生成は、今までどおり鍵も端末も要らない（生成機で回す手順 1）。
func TestListingWithoutKeyNeedsNoTerminal(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "edr-agent-linux-amd64"), []byte("BUILD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, stderr := runMain(t, "", "--dir", d, "--version", "1.4.3"); code != 0 {
		t.Fatalf("一覧の生成が失敗しました: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(d, updater.ReleaseManifestName)); err != nil {
		t.Fatal(err)
	}
}

// ─── ★ --by の付け忘れは、鍵を読む前・何かを書く前に止める ───────────────────
//
// 以前の --dir … --priv … は release.json を書いてから --by を検査していた。
// 端末で鍵が開けた後に止まるので、「新しい release.json と古い .sig」が残り、
// 全端末が署名検証で更新を見送った。端末の無いここでは鍵の読み込みでも止まる
// ので、**理由が --by であること**で、検査が鍵より前にあることを確かめる。
func TestMissingSignerStopsBeforeAnythingIsWritten(t *testing.T) {
	path, _ := encryptedKey(t)
	priv, err := decryptForTest(t, path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--dir", "", "--version", "1.4.3", "--priv", path},
		{"--sign", "", "--priv", path},
	} {
		t.Run(args[0], func(t *testing.T) {
			d := signedDist(t, priv)
			args[1] = d
			before := snapshot(t, d)
			code, stderr := runMain(t, testPass+"\n", args...)
			if code != 2 {
				t.Fatalf("--by 無しの署名が終了コード 2 で止まっていません（%d, stderr: %s）", code, stderr)
			}
			if !strings.Contains(stderr, "--by が要ります") {
				t.Errorf("--by の検査が鍵の読み込みより後にあります（stderr: %s）", stderr)
			}
			assertUnchanged(t, d, before)
			assertNoTempFiles(t, d)
		})
	}
}

// ─── ★ 署名した組は検証に通り、一時ファイルを残さない ──────────────────────

func TestSignedPairVerifiesAndRecordsTrimmedSigner(t *testing.T) {
	path, k := encryptedKey(t)
	priv, err := decryptForTest(t, path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	d := signedDist(t, priv)
	if err := signManifest(d, priv, " bob \t"); err != nil {
		t.Fatal(err)
	}
	got := snapshot(t, d)
	if err := license.VerifyDetachedWith(&k.PublicKey, got.manifest, strings.TrimSpace(string(got.sig))); err != nil {
		t.Fatalf(".sig が release.json と一致しません: %v", err)
	}
	var m updater.ReleaseManifest
	if err := json.Unmarshal(got.manifest, &m); err != nil {
		t.Fatal(err)
	}
	if m.SignedBy != "bob" {
		t.Errorf("署名者が %q で記録されています（requireSigner が見るのと同じ \"bob\" のはず）", m.SignedBy)
	}
	assertNoTempFiles(t, d)
}

// ─── ★ 一時ファイルの段階で失敗したら、配布中の 2 つはどちらも変わらない ─────────
//
// writeSignedPair の要はここにある。.sig の一時ファイルを書けなかった（容量
// 不足など）ときに、release.json だけが先に置き換わると「新しい release.json と
// 古い .sig」になり、全端末が署名検証で更新を見送る。直接 os.WriteFile で書く
// 形に戻すと、この検査が落ちる（差し替えた writeTempFn が呼ばれず、エラーも返らない）。
func TestFailedTempWriteLeavesTheServedPairUntouched(t *testing.T) {
	path, _ := encryptedKey(t)
	priv, err := decryptForTest(t, path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	d := signedDist(t, priv)
	before := snapshot(t, d)

	calls := 0
	orig := writeTempFn
	writeTempFn = func(dir, name string, data []byte) (string, error) {
		calls++
		if name == updater.ReleaseManifestSigName {
			return "", os.ErrInvalid // 容量不足などの代わり
		}
		return orig(dir, name, data)
	}
	t.Cleanup(func() { writeTempFn = orig })

	if err := signManifest(d, priv, "bob"); err == nil {
		t.Fatal(".sig の一時ファイルを書けなかったのにエラーになりません")
	}
	if calls != 2 {
		t.Errorf("一時ファイルを %d 回作ろうとしました（release.json と .sig の 2 回のはず）", calls)
	}
	assertUnchanged(t, d, before)
	assertNoTempFiles(t, d)
}

// 一時ファイル経由で置き換えるので、成功しても失敗しても残骸を残さないこと。
// 配布ディレクトリはそのまま公開されるので、残ると配布物に見える。
func assertNoTempFiles(t *testing.T, d string) {
	t.Helper()
	entries, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("一時ファイルが残っています: %s", e.Name())
		}
	}
}

// ─── エージェントが読めない版には署名しない ───────────────────────────────
//
// main の手動配備でできた置き場は `.staged/main-<sha>/` で、手順書どおり置き場の
// 名前を --version に渡すと `main-<sha>` に署名することになる。署名は通り、
// サーバも配れると言うのに、全端末が「マニフェストの版を解釈できません」で
// 更新を中止する（2026-10-15 に踏みかけた）。

func TestListingRefusesAVersionTheAgentCannotRead(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "edr-agent-linux-amd64"), []byte("BUILD"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stderr := runMain(t, "", "--dir", d, "--version", "main-de0be92")
	if code == 0 {
		t.Fatal("main-de0be92 で一覧が作れてしまった（全端末が更新を中止する版）")
	}
	if !strings.Contains(stderr, "main-de0be92") {
		t.Errorf("どの版が駄目なのかを言っていない: %s", stderr)
	}
	if _, err := os.Stat(filepath.Join(d, updater.ReleaseManifestName)); err == nil {
		t.Error("断ったのに release.json が書き出されている")
	}
}

// 一覧を作るのは鍵の無い機械（サーバやコンテナ）なので、そこの releasegen が
// 古ければ版の確認を通らずに一覧ができる。署名の直前にも止まること。
func TestSignRefusesAManifestTheAgentCannotRead(t *testing.T) {
	keyPath, _ := encryptedKey(t)
	priv, err := decryptForTest(t, keyPath, testPass)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "edr-agent-linux-amd64"), []byte("BUILD"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := updater.BuildReleaseManifest(d, "1.4.27", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	m.Version = "main-de0be92" // 確認の無い古い releasegen が書いた一覧
	raw, err := updater.MarshalReleaseManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, updater.ReleaseManifestName), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, d)

	for _, by := range []string{"alice", ""} {
		if err := signManifest(d, priv, by); err == nil {
			t.Fatalf("by=%q: main-de0be92 の一覧に署名してしまった", by)
		}
		assertUnchanged(t, d, before)
	}
}

// ─── ★ 配布元へ戻すファイルを、署名したその場で名指しする ─────────────────────
//
// **鍵のある機械は配布元と別**で、そこが分かれていることがこの仕組みの要点
// （鍵をサーバにも CI にも置かない）。だから運用者は「署名が済んだ。何を
// 運べばいいのか」をこの出力から読む。
//
// `--by` を付けると stampAndSign が signed_by / signed_at を一覧に入れ、
// **その新しいバイト列**に署名する。したがって戻すのは release.json と
// release.json.sig の 2 つ。以前この出力は `.sig` だけを名指ししていて、
// 2026-10-28 に実際に `.sig` だけが戻され、署名の検証が落ちた（配布
// ディレクトリへ置く前に気づいたので実害は無し）。
//
// `--by` 無しのときは一覧が変わらないので `.sig` だけ。**変わっていない
// ファイルを運ばせない**ために、そこは言い分ける。
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		done <- buf.String()
	}()
	fn()
	os.Stdout = orig
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out := <-done
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSigningWithASignerNamesBothFilesToCarryBack(t *testing.T) {
	path, _ := encryptedKey(t)
	priv, err := decryptForTest(t, path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	d := signedDist(t, priv)

	out := captureStdout(t, func() {
		if err := signManifest(d, priv, "alice"); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("出力:\n%s", out)

	manifest := filepath.Join(d, updater.ReleaseManifestName)
	sig := filepath.Join(d, updater.ReleaseManifestSigName)
	// ★**行末まで見る。** `release.json` は `release.json.sig` の部分文字列なので、
	// Contains(out, manifest) だけでは **`.sig` の行に当たって通ってしまう** ——
	// release.json を一度も名指ししていない出力でも緑になる。書いた直後に変異で
	// 確かめて気づいた（この検査が最初に素通りした）。
	if !strings.Contains(out, manifest+"\n") {
		t.Errorf("--by を付けたのに %s を**それ単体で**名指ししていません。\n"+
			"  署名は書き換えた release.json に対して付くので、.sig だけ戻すと検証に落ちます\n"+
			"  （2026-10-28 に実際に踏みました）。出力:\n%s", manifest, out)
	}
	if !strings.Contains(out, sig) {
		t.Errorf("%s を名指ししていません。出力:\n%s", sig, out)
	}
	if !strings.Contains(out, "2 つ") {
		t.Errorf("「戻すのは 2 つ」と言っていません。1 つだけ運ばれる余地が残ります。出力:\n%s", out)
	}
}

// --by 無しなら一覧は変わらないので、戻すのは .sig だけ。**変わっていない
// ファイルを運ばせない。**
func TestSigningWithoutASignerNamesOnlyTheSignature(t *testing.T) {
	path, _ := encryptedKey(t)
	priv, err := decryptForTest(t, path, testPass)
	if err != nil {
		t.Fatal(err)
	}
	d := signedDist(t, priv)

	out := captureStdout(t, func() {
		if err := signManifest(d, priv, ""); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("出力:\n%s", out)

	if !strings.Contains(out, filepath.Join(d, updater.ReleaseManifestSigName)) {
		t.Errorf("%s を名指ししていません。出力:\n%s",
			filepath.Join(d, updater.ReleaseManifestSigName), out)
	}
	if strings.Contains(out, "2 つ") {
		t.Errorf("--by 無しでは一覧は変わらないので、2 つ戻せと言ってはいけません。出力:\n%s", out)
	}
}
