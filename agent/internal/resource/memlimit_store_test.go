package resource

import (
	"os"
	"path/filepath"
	"testing"
)

// TestTheAcceptedCeilingSurvivesARestart —— ★Codex が #2064 で見つけた穴。
//
// apply_policy は割り当てのときに 1 回だけ送られる。サーバに再送は無く
// （`EnqueueApplyPolicy` の呼び出しは `Assign` の 1 か所だけ）、端末が自分の
// ポリシーを引く口も無く、`config.Manager.ApplyRemote` は記憶の中だけを
// 書き換える。だから控えが無いと、**運用者が入れた上限は次の再起動で黙って
// 既定に戻る** —— しかも updater は版を当てるたびに再起動するので、
// この端末は 2026-11-20 の 1 日で 3 回（1.4.48・1.4.49・1.4.50）再起動している。
func TestTheAcceptedCeilingSurvivesARestart(t *testing.T) {
	dir := t.TempDir()

	if _, ok := LoadMemLimitMB(dir); ok {
		t.Fatal("まだ何も控えていないので、見つからないこと")
	}
	if err := SaveMemLimitMB(dir, 256); err != nil {
		t.Fatalf("控え: %v", err)
	}
	got, ok := LoadMemLimitMB(dir)
	if !ok || got != 256 {
		t.Fatalf("読み戻し = (%d, %v), want (256, true)", got, ok)
	}

	// 再起動の形: 控えがあればそれで Throttle を建てる
	th := New(got)
	if th.overLimit(200) {
		t.Error("200MB は控えた 256MB の下。既定の 150 を見ていると赤になる")
	}
}

// TestACorruptCeilingFileDoesNotDisableTheCeiling —— 壊れた控えで上限が
// 消えてはいけない。`overLimit` は 0 を「上限なし」と読むので、0 や空や
// ゴミを「見つかった」と返すと、**控えのファイルを壊すだけで上限を外せる**。
//
// 「読めなかったのは 0 ではなく不明」（TestAFailedReadIsTreatedAsUnknownNotAsZero）
// と同じ規則である。
func TestACorruptCeilingFileDoesNotDisableTheCeiling(t *testing.T) {
	for _, body := range []string{"", "   \n", "0", "64", "abc", "-5", "256MB", "1e9"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, memLimitFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, ok := LoadMemLimitMB(dir); ok {
			t.Errorf("中身 %q を %dMB として受け入れました。既定に落ちること", body, got)
		}
	}
}

// TestTheSavedCeilingIsNotWorldWritable —— 控えは秘密ではないが、誰でも
// 書けるなら誰でも上限を上げられる。データディレクトリの他の状態ファイルと
// 同じ 0600 にする。
//
// ★Windows では Unix の許可ビットが意味を持たないので、そこでは測らない
// （測れないものを緑と呼ばない）。
func TestTheSavedCeilingIsNotWorldWritable(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Windows では Unix の許可ビットを測れません")
	}
	dir := t.TempDir()
	if err := SaveMemLimitMB(dir, 256); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, memLimitFile))
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode&0o177 != 0 {
		t.Errorf("mode = %04o, want 0600 以下", mode)
	}
}

// TestAnEmptyDataDirIsRefusedRatherThanWritingToTheWorkingDirectory ——
// `dir` が空だと filepath.Join は相対パスを返すので、**agent の作業
// ディレクトリ**にファイルを作ってしまう。
func TestAnEmptyDataDirIsRefusedRatherThanWritingToTheWorkingDirectory(t *testing.T) {
	if err := SaveMemLimitMB("", 256); err == nil {
		t.Error("データディレクトリが空なら断ること")
	}
	if _, ok := LoadMemLimitMB(""); ok {
		t.Error("データディレクトリが空なら見つからないこと")
	}
	if _, err := os.Stat(memLimitFile); err == nil {
		t.Errorf("作業ディレクトリに %s を作っています", memLimitFile)
	}
}
