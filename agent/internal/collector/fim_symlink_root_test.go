package collector

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// 監視対象のディレクトリが symlink のとき、その配下を見られること。
//
// **`/bin` と `/sbin` は近年のディストリでは symlink です**（usrmerge。
// RHEL 10 / 近年の Debian・Ubuntu すべて）。既定の監視対象にこの 2 つが
// 入っているので、この欠陥はほぼ全ての Linux 端末で出ます。
//
// 走査は `os.Stat`（symlink を辿る）でディレクトリと判定してから
// `filepath.WalkDir` に渡していました。**WalkDir は symlink を辿りません** ——
// root を `os.Lstat` で見るので、`/bin` は「ディレクトリではないもの」として
// walkFn に渡り、ファイルとしてハッシュ計算に回されます。`os.Open` は
// symlink を辿るため、開いた先はディレクトリで `read /bin: is a directory`。
//
// 実測 (2026-09-28、検証環境の RHEL 端末):
//
//	{"msg":"[fim] ファイルハッシュ取得失敗","path":"/bin","error":"read /bin: is a directory"}
//	{"msg":"[fim] ファイルハッシュ取得失敗","path":"/sbin","error":"read /sbin: is a directory"}
//	{"msg":"[fim] 監視対象の一部を見られていません…","unreadable":2,"blocked":0}
//
// 60 秒ごとに繰り返され、**telemetry_mode が恒久的に failed** になります。
// そうなると「本当に読めないファイルが出た」ときに区別が付きません ——
// /etc/shadow が読めなくなっても、数が 2 から 3 に変わるだけです。
func TestSymlinkedDirectoryRootIsWalked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink の作成に管理者権限が要るため")
	}
	root := t.TempDir()

	// 実体のディレクトリと、その中のファイル（/usr/bin 相当）
	real := filepath.Join(root, "usr-bin")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(real, "ls")
	if err := os.WriteFile(want, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// それを指す symlink（/bin 相当）
	link := filepath.Join(root, "bin")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlink を作れません: %v", err)
	}

	f := &FIMCollector{
		rules:      []FIMRule{{Path: link, Recursive: false}},
		hashes:     map[string]string{},
		unreadable: map[string]struct{}{},
	}

	paths := f.expandRules()

	// symlink そのものをハッシュ対象にしてはいけない（開くとディレクトリ）。
	for _, p := range paths {
		if p == link {
			t.Errorf("symlink のディレクトリ %q をファイルとして数えています"+
				"（ハッシュ計算が is a directory で失敗し続けます）", link)
		}
	}

	// 配下のファイルは見られていること。
	var found bool
	for _, p := range paths {
		if filepath.Base(p) == "ls" {
			found = true
		}
	}
	if !found {
		t.Errorf("symlink 配下のファイルが監視対象に入っていません: %v", paths)
	}
}

// usrmerge そのものの形（/bin -> usr/bin）で、報告が「健全」に戻ること。
//
// **数えているのは件数ではなく、報告の状態です。** unreadable が 1 件でも
// 残ると telemetry_mode は failed のままで、本当の欠測がその中に埋もれます。
func TestUsrMergeLayoutLeavesNothingUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink の作成に管理者権限が要るため")
	}
	root := t.TempDir()

	// /usr/bin と /usr/sbin に相当する実体
	for _, d := range []string{"usr/bin", "usr/sbin"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, d, "tool"), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// /bin -> usr/bin, /sbin -> usr/sbin（実機と同じ相対 symlink）
	for _, l := range [][2]string{{"usr/bin", "bin"}, {"usr/sbin", "sbin"}} {
		if err := os.Symlink(l[0], filepath.Join(root, l[1])); err != nil {
			t.Skipf("symlink を作れません: %v", err)
		}
	}

	f := &FIMCollector{
		rules: []FIMRule{
			{Path: filepath.Join(root, "bin")},
			{Path: filepath.Join(root, "sbin")},
			{Path: filepath.Join(root, "usr/bin")},
			{Path: filepath.Join(root, "usr/sbin")},
		},
		hashes:     map[string]string{},
		unreadable: map[string]struct{}{},
	}
	// **リンク先の中身を二重に数えないこと。** /bin と /usr/bin は同じ中身なので、
	// 監視対象は実体側の 2 本だけになる。root に `base + "/"` を渡す直し方だと
	// `bin/tool` と `usr/bin/tool` が別々に数えられ、同じ変更が 2 回報告される。
	// 走査は root 自体の symlink だけを辿り、祖先は書かれた綴りのまま残す
	// （resolveRootLink）。TempDir が symlink の下にあっても（macOS の
	// /var -> /private/var）、/bin の行き先と /usr/bin のルールは同じ綴りになる。
	paths := f.expandRules()
	wantPaths := map[string]bool{
		filepath.Join(root, "usr/bin/tool"):  true,
		filepath.Join(root, "usr/sbin/tool"): true,
	}
	if len(paths) != len(wantPaths) {
		t.Errorf("監視対象が %d 本あります（期待は実体側の %d 本）: %v", len(paths), len(wantPaths), paths)
	}
	for _, p := range paths {
		if !wantPaths[p] {
			t.Errorf("実体ではないパス %q を監視対象に入れています（二重計上）", p)
		}
	}

	f.seedHashes()

	if n := len(f.unreadable); n != 0 {
		var names []string
		for p := range f.unreadable {
			names = append(names, p)
		}
		t.Errorf("読めない対象が %d 件残っています: %v"+
			"（実機では /bin と /sbin がこれに当たり、failed が固定していました）", n, names)
	}
	if n := len(f.blocked); n != 0 {
		t.Errorf("見に行けない対象が %d 件残っています: %v", n, f.blocked)
	}
}

// 監視対象のパスは、ルールに書かれた綴りのまま記録すること（root 自体が
// symlink でない限り、祖先を解決しない）。
//
// 走査の root を filepath.EvalSymlinks で解決していた間（#1328）、Windows では
// 8.3 の短い名前（C:\Users\RUNNER~1\...）が長い名前に書き換わり、記録される
// パスがルールの綴りとも「見に行けなかった」範囲の綴りとも食い違った。
// 見に行けなかっただけの配下が削除として報告され、イベントは別のパスで出た
// （2026-10-01、Windows の CI で FIM の検査 6 本が落ちた）。8.3 の名前は
// Linux では作れないので、同じ「祖先の綴りが書き換わる」形を、祖先に
// symlink を置いて確かめる。
func TestRuleSpellingIsKeptWhenOnlyAnAncestorIsALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink の作成に管理者権限が要るため（Windows は 8.3 の名前で同じ形を FIM の各検査が見ている）")
	}
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.MkdirAll(filepath.Join(real, "watched"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "watched", "a"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Skipf("symlink を作れません: %v", err)
	}

	written := filepath.Join(alias, "watched")
	f := &FIMCollector{
		rules:      []FIMRule{{Path: written, Recursive: true}},
		hashes:     map[string]string{},
		unreadable: map[string]struct{}{},
	}
	paths := f.expandRules()
	want := filepath.Join(written, "a")
	if len(paths) != 1 || paths[0] != want {
		t.Errorf("監視対象 = %v, want [%s]（ルールに書いた綴りのまま）", paths, want)
	}
}

// 相対の symlink（/bin -> usr/bin）の行き先は、リンク自身のディレクトリから
// 読むこと。作業ディレクトリから読むと行き先が見つからず、配下が丸ごと
// 監視されない（存在しないパスは失敗にも数えないので、黙って抜ける）。
// TestUsrMergeLayoutLeavesNothingUnreadable は /usr/bin のルールも持つので、
// /bin 側が空振りしても件数が合ってしまう。ここは /bin のルールだけで見る。
func TestRelativeRootLinkIsReadFromItsOwnDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink の作成に管理者権限が要るため")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "usr", "bin", "tool"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("usr", "bin"), filepath.Join(root, "bin")); err != nil {
		t.Skipf("symlink を作れません: %v", err)
	}

	f := &FIMCollector{
		rules:      []FIMRule{{Path: filepath.Join(root, "bin")}},
		hashes:     map[string]string{},
		unreadable: map[string]struct{}{},
	}
	paths := f.expandRules()
	want := filepath.Join(root, "usr", "bin", "tool")
	if len(paths) != 1 || paths[0] != want {
		t.Errorf("監視対象 = %v, want [%s]（相対リンクの行き先をリンクの場所から読む）", paths, want)
	}
}

// 監視対象の symlink が相対の `..` を含み、その親自身が symlink のとき、字句で
// 畳んだ先ではなく実体の先を歩くこと。
//
// カーネルは `..` を実体の親で辿る。字句で畳むと別のディレクトリになり、
// そこが無ければルールは何も見なくなり、在れば**別の中身を見る**。
func TestRelativeLinkThroughSymlinkedParentWalksTheRealTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink の作成に管理者権限が要るため")
	}
	root := t.TempDir()
	mk := func(rel string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// 実体: root/mnt/opt と、その隣の root/mnt/data/secret
	mk("mnt/data/secret")
	if err := os.MkdirAll(filepath.Join(root, "mnt", "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 字句で畳んだときに当たる囮: root/data/decoy
	mk("data/decoy")
	// root/opt -> mnt/opt（親が symlink）、その中の app -> ../data
	if err := os.Symlink("mnt/opt", filepath.Join(root, "opt")); err != nil {
		t.Skipf("symlink を作れません: %v", err)
	}
	if err := os.Symlink("../data", filepath.Join(root, "mnt", "opt", "app")); err != nil {
		t.Fatal(err)
	}

	f := &FIMCollector{
		rules:      []FIMRule{{Path: filepath.Join(root, "opt", "app"), Recursive: true}},
		hashes:     map[string]string{},
		unreadable: map[string]struct{}{},
	}
	paths := f.expandRules()
	if len(paths) != 1 || filepath.Base(paths[0]) != "secret" {
		t.Errorf("paths = %v, want 実体の先の secret だけ（字句で畳むと囮の decoy を見る）", paths)
	}
}

// root 自体が相対の symlink で、祖先にも symlink があるとき、相対の行き先は
// リンクのあるディレクトリから読み、綴りは祖先を書き換えずに残すこと。
//
// 行き先を読み違えると、実体と照らした確かめで EvalSymlinks に戻るので、
// 見る中身は正しいまま**綴りだけが祖先ごと書き換わる**（alias/… が real/… になる）。
// 祖先が symlink でない配置では、その 2 つの綴りが一致して区別できない。
func TestRelativeRootLinkKeepsTheRuleSpellingUnderALinkedAncestor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink の作成に管理者権限が要るため")
	}
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.MkdirAll(filepath.Join(real, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(real, "usr", "bin", "tool"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(real, "bin")); err != nil {
		t.Skipf("symlink を作れません: %v", err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}

	f := &FIMCollector{
		rules:      []FIMRule{{Path: filepath.Join(alias, "bin")}},
		hashes:     map[string]string{},
		unreadable: map[string]struct{}{},
	}
	paths := f.expandRules()
	want := filepath.Join(alias, "usr", "bin", "tool")
	if len(paths) != 1 || paths[0] != want {
		t.Errorf("paths = %v, want [%s]（相対の行き先はリンクの隣から読み、祖先の綴りは残す）", paths, want)
	}
}
