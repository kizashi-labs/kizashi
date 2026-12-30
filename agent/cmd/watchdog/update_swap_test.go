package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// TestSwapWorksWhenStagingIsOnAnotherMount は、**実機で自動更新が一度も
// 成立していなかった原因**を固定する。
//
// 2026-09-08、検証端末のウォッチドッグは更新のたびにこれで落ちていた:
//
//	新しいバイナリの移動に失敗しました:
//	  rename /etc/edr/edr-agent.new /usr/local/bin/edr-agent: invalid cross-device link
//
// **両者は同じファイルシステム上にある**（`stat -c %d` は同じ、シェルからの
// rename は成功する）。EXDEV になるのは、出荷している systemd unit の
// `ReadWritePaths=… /etc/edr` が**サービスのマウント名前空間で /etc/edr を
// 別マウントにする**ため。出荷物どうしが噛み合っていなかった。
//
// 症状は「更新が入らない」では済まなかった: 適用 → 終了 → 入れ替え失敗 →
// 旧版で再起動 → 30 秒後にまた適用、を **33 秒周期で延々繰り返した**。
// サーバから見えるのは「更新を提示している」ことだけで、端末が回り続けて
// いることは分からない。
func TestSwapWorksWhenStagingIsOnAnotherMount(t *testing.T) {
	// staging (dataDir) と実体の置き場を別ディレクトリにする。実機の
	// /etc/edr と /usr/local/bin にあたる。
	dataDir := t.TempDir()
	binDir := t.TempDir()

	agentBin := filepath.Join(binDir, "edr-agent")
	if err := os.WriteFile(agentBin, []byte("OLD BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	newBin := filepath.Join(dataDir, "edr-agent.new")
	if err := os.WriteFile(newBin, []byte("NEW BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeMarker(t, dataDir, newBin, "1.4.11")

	// **ディレクトリをまたぐ rename を EXDEV にする。** 実機の名前空間を
	// テストから作れないので、失敗そのものを注入する。ここを注入しないと、
	// 同じファイルシステム上で走るこの検査は**壊れた実装でも緑になる**。
	restore := failCrossDirRename(t)
	defer restore()

	updated, err := checkAndApplyUpdate(agentBin, dataDir)
	if err != nil {
		t.Fatalf("入れ替えに失敗しました: %v", err)
	}
	if !updated {
		t.Fatal("updated=false。入れ替えたと報告していません")
	}

	got, err := os.ReadFile(agentBin)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "NEW BINARY" {
		t.Errorf("置き換わっていません: %q", string(got))
	}

	// 退避が残っていること（巻き戻せる）。
	if _, err := os.Stat(backupBinPath(agentBin)); err != nil {
		t.Errorf("退避が残っていません: %v", err)
	}
	// マーカーと staging が消えていること。残ると次回起動でまた入れ替えを試みる。
	if _, err := os.Stat(filepath.Join(dataDir, ".update-pending")); !os.IsNotExist(err) {
		t.Error("マーカーが残っています。毎回の起動で入れ替えを試み続けます")
	}
	if _, err := os.Stat(newBin); !os.IsNotExist(err) {
		t.Error("staging のバイナリが残っています")
	}
	// 実行ビット。**Windows には Unix のパーミッションが無く常に rw- に
	// 見える**ので、そこで判定すると OS ごとに違う答えを出す検査になる。
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(agentBin); err == nil && fi.Mode().Perm()&0o111 == 0 {
			t.Errorf("実行権限がありません: %v", fi.Mode())
		}
	}
	// 一時ファイルを置き去りにしていないこと。
	if _, err := os.Stat(agentBin + ".new-tmp"); !os.IsNotExist(err) {
		t.Error("一時ファイルが残っています")
	}
}

// 入れ替えに失敗したときは、エージェントが消えないこと。
func TestFailedSwapRestoresTheRunningBinary(t *testing.T) {
	dataDir := t.TempDir()
	binDir := t.TempDir()

	agentBin := filepath.Join(binDir, "edr-agent")
	if err := os.WriteFile(agentBin, []byte("OLD BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	// staging のバイナリを**読めない場所**にする代わりに、marker だけ書いて
	// 実体を置かない。「新しいバイナリが見つかりません」で失敗する経路。
	writeMarker(t, dataDir, filepath.Join(dataDir, "missing.new"), "1.4.11")

	updated, err := checkAndApplyUpdate(agentBin, dataDir)
	if err == nil {
		t.Fatal("失敗するはずの入れ替えが成功しました")
	}
	if updated {
		t.Error("updated=true。失敗したのに入れ替えたと報告しています")
	}
	got, err := os.ReadFile(agentBin)
	if err != nil {
		t.Fatalf("エージェントが消えています: %v", err)
	}
	if string(got) != "OLD BINARY" {
		t.Errorf("動いていたバイナリが壊れました: %q", string(got))
	}
}

// 置かれていた更新の中身が、取得時に検証したものと違うときは据えない。
func TestAStagedBinaryThatChangedIsNotInstalled(t *testing.T) {
	const good = "NEW BINARY"
	sum := sha256.Sum256([]byte(good))
	want := hex.EncodeToString(sum[:])
	for _, tc := range []struct {
		name, staged, sha string
		install           bool
	}{
		{"一致", good, want, true},
		{"大文字の 16 進", good, strings.ToUpper(want), true},
		{"途中で切れている", good[:4], want, false},
		{"別の中身", "BAD BINARY", want, false},
		{"古いエージェントの印（ダイジェスト無し）", good, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir, binDir := t.TempDir(), t.TempDir()
			agentBin := filepath.Join(binDir, "edr-agent")
			newBin := filepath.Join(dataDir, "edr-agent.new")
			for p, body := range map[string]string{
				agentBin: "OLD BINARY", backupBinPath(agentBin): "OLDER", newBin: tc.staged,
			} {
				if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// 鍵の綴りはエージェント側（internal/updater）と同じ文字で書く。
			b, err := json.Marshal(map[string]string{"new_binary": newBin, "version": "1.4.67", "sha256": tc.sha})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dataDir, ".update-pending"), b, 0o644); err != nil {
				t.Fatal(err)
			}

			updated, err := checkAndApplyUpdate(agentBin, dataDir)
			if updated != tc.install || (err == nil) != tc.install {
				t.Fatalf("updated=%v err=%v, want install=%v", updated, err, tc.install)
			}
			wantBin, wantBak := "OLD BINARY", "OLDER"
			if tc.install {
				wantBin, wantBak = good, "OLD BINARY"
			}
			for p, want := range map[string]string{agentBin: wantBin, backupBinPath(agentBin): wantBak} {
				if got, err := os.ReadFile(p); err != nil || string(got) != want {
					t.Errorf("%s = %q, %v, want %q", filepath.Base(p), got, err, want)
				}
			}
			// 印が残ると、エージェントが殺されても更新のための終了に見える。
			if updatePending(dataDir) {
				t.Error("印が残っています")
			}
			for _, p := range []string{newBin, agentBin + ".new-tmp"} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Errorf("%s が残っています", filepath.Base(p))
				}
			}
		})
	}
}

// 自己検査の後に中身が変わったウォッチドッグも据えない（据えるのは写しなので、
// 照合も写しに対して行う）。
func TestMoveIntoPlaceChecksWhatItInstalls(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "new"), filepath.Join(dir, "bin")
	if err := os.WriteFile(src, []byte("CHANGED"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := moveIntoPlace(src, dst, strings.Repeat("0", 64)); !errors.Is(err, errStagedDigest) {
		t.Fatalf("err = %v, want errStagedDigest", err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Error("照合に落ちたものが据えられています")
	}
}

func writeMarker(t *testing.T, dataDir, newBin, version string) {
	t.Helper()
	b, err := json.Marshal(updateMarker{NewBinary: newBin, Version: version})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, ".update-pending"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// failCrossDirRename はディレクトリをまたぐ rename を EXDEV で落とす。
// 同一ディレクトリ内の rename は通す（実機のマウント名前空間と同じ挙動）。
func failCrossDirRename(t *testing.T) (restore func()) {
	t.Helper()
	orig := renameFn
	renameFn = func(oldpath, newpath string) error {
		if filepath.Dir(oldpath) != filepath.Dir(newpath) {
			return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: syscall.EXDEV}
		}
		return orig(oldpath, newpath)
	}
	return func() { renameFn = orig }
}
