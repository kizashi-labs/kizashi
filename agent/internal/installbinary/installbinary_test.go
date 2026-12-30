package installbinary

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

var (
	oldBin = []byte("OLD-AGENT-1.4.19")
	newBin = []byte("NEW-AGENT-1.4.21")
	// 置かれたままの更新（10-01 の回に残っていたもの）。
	staged = []byte("STAGED-AGENT-1.4.20")
)

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

var fixedNow = time.Date(2026, 10, 5, 12, 34, 56, 0, time.UTC)

const tsSuffix = "20261005T123456Z"

// rhel は RHEL の検証端末の配置を作る（サーバのインストーラの形）。
//
//	/opt/edr-agent/edr-agent      … 動いている実体（旧版）
//	/etc/edr-agent/agent.sha256    … 旧版のハッシュ
//	/etc/edr-agent/.update-pending / .update-attempts / edr-agent.new
//	                               … 自動更新が置いて、入れ替えられずに残ったもの
type rhel struct {
	root, binDir, dataDir, target, source string
}

func newRHEL(t *testing.T) rhel {
	t.Helper()
	root := t.TempDir()
	r := rhel{
		root:    root,
		binDir:  filepath.Join(root, "opt", "edr-agent"),
		dataDir: filepath.Join(root, "etc", "edr-agent"),
	}
	r.target = filepath.Join(r.binDir, "edr-agent")
	r.source = filepath.Join(root, "tmp", "edr-agent-1.4.21")
	must(t, os.MkdirAll(r.binDir, 0o755))
	must(t, os.MkdirAll(r.dataDir, 0o700))
	must(t, os.MkdirAll(filepath.Dir(r.source), 0o755))
	must(t, os.WriteFile(r.target, oldBin, 0o755))
	must(t, os.WriteFile(r.source, newBin, 0o644))
	must(t, os.WriteFile(filepath.Join(r.dataDir, "agent.sha256"), []byte(digest(oldBin)), 0o600))
	must(t, os.WriteFile(filepath.Join(r.dataDir, ".update-pending"), []byte(`{"version":"1.4.20"}`), 0o644))
	must(t, os.WriteFile(filepath.Join(r.dataDir, ".update-attempts"), []byte(`{"version":"x","attempts":3}`), 0o644))
	must(t, os.WriteFile(filepath.Join(r.dataDir, "edr-agent.new"), staged, 0o755))
	return r
}

func (r rhel) plan() Plan {
	return Plan{
		Source:       r.source,
		ExpectSHA256: "sha256:" + strings.ToUpper(digest(newBin)),
		Target:       r.target,
		DataDir:      r.dataDir,
		Units:        []string{"edr-watchdog"},
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("準備できません: %v", err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%s を読めません: %v", p, err)
	}
	return string(b)
}

// tree は root 以下の名前と中身を並べる。「何も変えていない」の判定に使う。
func tree(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if fi.IsDir() {
			lines = append(lines, rel+"/")
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		lines = append(lines, fmt.Sprintf("%s %o %s", rel, fi.Mode().Perm(), b))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

// fakeService は systemd の代わり。呼ばれた順を記録し、止めた・起こした瞬間の
// 端末の状態を見られるようにする。
type fakeService struct {
	active   map[string]bool
	calls    []string
	stopErr  error
	startErr error
	// staysUp が false だと、起動後の確認で「動いていない」と答える。
	staysUp bool
	onStop  func()
	onStart func()
}

func newFakeService(active ...string) *fakeService {
	f := &fakeService{active: map[string]bool{}, staysUp: true}
	for _, a := range active {
		f.active[a] = true
	}
	return f
}

func (f *fakeService) IsActive(name string) (bool, error) {
	f.calls = append(f.calls, "is-active "+name)
	return f.active[name], nil
}

func (f *fakeService) Stop(name string) error {
	f.calls = append(f.calls, "stop "+name)
	if f.stopErr != nil {
		return f.stopErr
	}
	if f.onStop != nil {
		f.onStop()
	}
	f.active[name] = false
	return nil
}

func (f *fakeService) Start(name string) error {
	f.calls = append(f.calls, "start "+name)
	if f.startErr != nil {
		return f.startErr
	}
	if f.onStart != nil {
		f.onStart()
	}
	f.active[name] = f.staysUp
	return nil
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func opts(svc Service) Options {
	return Options{
		Service: svc,
		Now:     func() time.Time { return fixedNow },
		Log:     quiet(),
		GOOS:    "linux",
	}
}

func outcome(t *testing.T, err error) Outcome {
	t.Helper()
	var ie *Error
	if !errors.As(err, &ie) {
		t.Fatalf("*Error ではありません: %v", err)
	}
	return ie.Outcome
}

// **ハッシュが合わなければ何も変えない。** サービスにも触らない。
func TestHashMismatchChangesNothing(t *testing.T) {
	r := newRHEL(t)
	before := tree(t, r.root)
	svc := newFakeService("edr-watchdog")

	p := r.plan()
	p.ExpectSHA256 = digest([]byte("something else"))
	_, err := Run(p, opts(svc))
	if err == nil {
		t.Fatal("ハッシュが合わないのに成功しました")
	}
	if got := outcome(t, err); got != Unchanged {
		t.Errorf("Outcome=%d, want Unchanged", got)
	}
	// 照合したのは渡された実体そのもの（写しではない）で、何と食い違ったかが分かること。
	if !strings.Contains(err.Error(), "一致しません") || !strings.Contains(err.Error(), r.source+" は sha256:"+digest(newBin)) ||
		!strings.Contains(err.Error(), "期待値は sha256:"+p.ExpectSHA256) {
		t.Errorf("理由が分かりません: %v", err)
	}
	if len(svc.calls) != 0 {
		t.Errorf("ハッシュが合わないのにサービスに触りました: %v", svc.calls)
	}
	if after := tree(t, r.root); after != before {
		t.Errorf("端末が変わりました:\n--- before\n%s\n--- after\n%s", before, after)
	}
}

// 8 段がこの順で、すべて行われること。10-01 の回に飛ばされた 6 と 7 が要。
func TestRunDoesAllEightStepsInOrder(t *testing.T) {
	r := newRHEL(t)
	svc := newFakeService("edr-watchdog")
	var relabeled []string

	svc.onStop = func() {
		// 止めた時点では、まだ何も入れ替えていないこと。
		if got := read(t, r.target); got != string(oldBin) {
			t.Errorf("止める前に入れ替えています: %q", got)
		}
	}
	svc.onStart = func() {
		// 起こす時点で 3〜7 が終わっていること。
		if got := read(t, r.target); got != string(newBin) {
			t.Errorf("起動時の実体が新しくありません: %q", got)
		}
		if got := read(t, filepath.Join(r.dataDir, "agent.sha256")); got != digest(newBin) {
			t.Errorf("起動時の agent.sha256 が新しい実体のハッシュではありません（binary_modified が上がる）: %q", got)
		}
		for _, n := range StagedUpdateFiles("linux") {
			if _, err := os.Lstat(filepath.Join(r.dataDir, n)); err == nil {
				t.Errorf("起動時に %s が残っています（ウォッチドッグが古い staged 版で上書きする／試行の上限で更新が止まる）", n)
			}
		}
		if len(relabeled) != 1 {
			t.Errorf("起動前に restorecon されていません: %v", relabeled)
		}
	}

	o := opts(svc)
	o.Relabel = func(p string) error {
		if got := read(t, p); got != string(newBin) {
			t.Errorf("入れ替える前にラベルを直しています")
		}
		relabeled = append(relabeled, p)
		return nil
	}
	res, err := Run(r.plan(), o)
	if err != nil {
		t.Fatalf("失敗しました: %v", err)
	}

	wantCalls := []string{"is-active edr-watchdog", "stop edr-watchdog", "start edr-watchdog", "is-active edr-watchdog"}
	if strings.Join(svc.calls, ",") != strings.Join(wantCalls, ",") {
		t.Errorf("サービス操作 = %v, want %v", svc.calls, wantCalls)
	}
	if len(relabeled) != 1 || relabeled[0] != r.target {
		t.Errorf("restorecon の対象 = %v, want [%s]", relabeled, r.target)
	}

	// 3. 退避は時刻付きで、旧版の中身のまま残る。
	wantBackup := r.target + ".bak-" + tsSuffix
	if res.Backup != wantBackup {
		t.Errorf("Backup=%q, want %q", res.Backup, wantBackup)
	}
	if got := read(t, wantBackup); got != string(oldBin) {
		t.Errorf("退避の中身が旧版ではありません: %q", got)
	}
	// 4.
	if got := read(t, r.target); got != string(newBin) {
		t.Errorf("入れ替わっていません: %q", got)
	}
	// Windows には実行ビットが無い（拡張子で決まる）。
	if fi, _ := os.Stat(r.target); runtime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0 {
		t.Errorf("実行権限がありません: %v", fi.Mode())
	}
	if _, err := os.Stat(r.target + ".install-tmp"); err == nil {
		t.Error("作業用の写しが残っています")
	}
	// 6.
	if got := read(t, filepath.Join(r.dataDir, "agent.sha256")); got != digest(newBin) {
		t.Errorf("agent.sha256=%q, want %q", got, digest(newBin))
	}
	// 7. 消さずに退避する。前の agent.sha256 も残す。
	aside := filepath.Join(r.dataDir, "install-binary-"+tsSuffix)
	if res.SetAsideDir != aside {
		t.Errorf("SetAsideDir=%q, want %q", res.SetAsideDir, aside)
	}
	for name, want := range map[string]string{
		".update-pending":  `{"version":"1.4.20"}`,
		".update-attempts": `{"version":"x","attempts":3}`,
		"edr-agent.new":    string(staged),
		"agent.sha256":     digest(oldBin),
	} {
		if got := read(t, filepath.Join(aside, name)); got != want {
			t.Errorf("退避した %s の中身 = %q, want %q", name, got, want)
		}
	}
	if len(res.SetAside) != 3 {
		t.Errorf("SetAside=%v", res.SetAside)
	}
	// 8.
	if len(res.Started) != 1 || res.Started[0] != "edr-watchdog" {
		t.Errorf("Started=%v", res.Started)
	}
}

// 10-01 の回の後始末: 実体は既に入っているが 6・7 が飛ばされている端末に、
// **同じコマンドをもう一度流せば直る**こと。
func TestRerunRepairsWhatTheSkippedRunLeftBehind(t *testing.T) {
	r := newRHEL(t)
	must(t, os.WriteFile(r.target, newBin, 0o755))
	svc := newFakeService("edr-watchdog")

	res, err := Run(r.plan(), opts(svc))
	if err != nil {
		t.Fatalf("失敗しました: %v", err)
	}
	if !res.AlreadyInstalled {
		t.Error("同じ実体なのに AlreadyInstalled になっていません")
	}
	if res.Backup != "" {
		t.Errorf("同じ実体なのに退避を作りました: %s", res.Backup)
	}
	if got := read(t, filepath.Join(r.dataDir, "agent.sha256")); got != digest(newBin) {
		t.Errorf("agent.sha256 が直っていません: %q", got)
	}
	for _, n := range StagedUpdateFiles("linux") {
		if _, err := os.Lstat(filepath.Join(r.dataDir, n)); err == nil {
			t.Errorf("%s が残っています", n)
		}
	}
	if len(res.Started) != 1 {
		t.Errorf("起こし直していません（agent.sha256 は起動時にしか読まれない）: %v", svc.calls)
	}
}

// dataDir が読み取り専用なら、止める前に気づいて何も変えない。
// 入れ替えた後で agent.sha256 を書けずに止まると、10-01 と同じ状態を自分で作る。
func TestReadOnlyDataDirChangesNothing(t *testing.T) {
	r := newRHEL(t)
	before := tree(t, r.root)
	svc := newFakeService("edr-watchdog")

	orig := writable
	t.Cleanup(func() { writable = orig })
	writable = func(dir string) error {
		if dir == r.dataDir {
			return &os.PathError{Op: "open", Path: dir, Err: errors.New("read-only file system")}
		}
		return orig(dir)
	}

	_, err := Run(r.plan(), opts(svc))
	if err == nil {
		t.Fatal("読み取り専用なのに成功しました")
	}
	if got := outcome(t, err); got != Unchanged {
		t.Errorf("Outcome=%d, want Unchanged", got)
	}
	if len(svc.calls) != 0 {
		t.Errorf("サービスに触りました: %v", svc.calls)
	}
	if after := tree(t, r.root); after != before {
		t.Errorf("端末が変わりました:\n--- before\n%s\n--- after\n%s", before, after)
	}
}

// 本物の読み取り専用ディレクトリで（root では chmod が効かないので飛ばす）。
func TestReadOnlyDataDirIsDetectedForReal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ではディレクトリへの chmod 0555 が書き込みを止めない（注入版の検査で確かめる）")
	}
	if os.Geteuid() == 0 {
		t.Skip("root では chmod 0555 が書き込みを止めない")
	}
	r := newRHEL(t)
	must(t, os.Chmod(r.dataDir, 0o555))
	t.Cleanup(func() { _ = os.Chmod(r.dataDir, 0o700) })
	_, err := Run(r.plan(), opts(newFakeService("edr-watchdog")))
	if err == nil || outcome(t, err) != Unchanged {
		t.Fatalf("読み取り専用を見逃しました: %v", err)
	}
	if got := read(t, r.target); got != string(oldBin) {
		t.Errorf("入れ替えてしまいました")
	}
}

// 止められなければ何も変えない（写しも残さない）。
func TestStopFailureChangesNothing(t *testing.T) {
	r := newRHEL(t)
	before := tree(t, r.root)
	svc := newFakeService("edr-watchdog")
	svc.stopErr = errors.New("Job for edr-watchdog.service canceled")

	_, err := Run(r.plan(), opts(svc))
	if err == nil || outcome(t, err) != Unchanged {
		t.Fatalf("Outcome が Unchanged ではありません: %v", err)
	}
	if after := tree(t, r.root); after != before {
		t.Errorf("端末が変わりました:\n--- before\n%s\n--- after\n%s", before, after)
	}
}

// 入れ替えた後で失敗したら、実体・agent.sha256・置かれたままの更新を元に戻し、
// サービスを起こし直す。
func TestFailureAfterSwapRollsBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		// hadHash: 前の agent.sha256 があったか（戻し方が「書き戻す」と「消す」で違う）
		hadHash bool
	}{
		{"前の agent.sha256 あり", true},
		{"前の agent.sha256 なし", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRHEL(t)
			if !tc.hadHash {
				must(t, os.Remove(filepath.Join(r.dataDir, "agent.sha256")))
			}
			// 置かれたままの更新の 2 つ目を移すところで落とす。実体と
			// agent.sha256 は書き換え済み、印は 1 つ移し済みの状態から戻せること。
			orig := rename
			t.Cleanup(func() { rename = orig })
			moved := 0
			rename = func(oldpath, newpath string) error {
				if strings.Contains(newpath, "install-binary-") {
					if moved++; moved == 2 {
						return errors.New("input/output error")
					}
				}
				return orig(oldpath, newpath)
			}
			before := tree(t, r.root)
			svc := newFakeService("edr-watchdog")

			_, err := Run(r.plan(), opts(svc))
			if err == nil {
				t.Fatal("失敗するはずが成功しました")
			}
			if got := outcome(t, err); got != RolledBack {
				t.Fatalf("Outcome=%d, want RolledBack: %v", got, err)
			}
			after := tree(t, r.root)
			// 退避した本体と、前の agent.sha256 の控え（空になった退避先）は
			// 証拠として残す。それ以外は元どおり。
			// 区切りとモードは OS で違う（Windows は \ と 666）ので、名前と中身で見る。
			backupRel := filepath.Join("opt", "edr-agent", "edr-agent.bak-"+tsSuffix)
			isBackup := func(l string) bool {
				return strings.HasPrefix(l, backupRel+" ") && strings.HasSuffix(l, " "+string(oldBin))
			}
			var kept []string
			hasBackup := false
			for _, l := range strings.Split(after, "\n") {
				switch {
				case isBackup(l):
					hasBackup = true
				case strings.Contains(l, "install-binary-"+tsSuffix):
				default:
					kept = append(kept, l)
				}
			}
			if strings.Join(kept, "\n") != before {
				t.Errorf("元に戻っていません:\n--- before\n%s\n--- after\n%s", before, after)
			}
			if !hasBackup {
				t.Errorf("退避した本体が残っていません:\n%s", after)
			}
			last := svc.calls[len(svc.calls)-1]
			if last != "start edr-watchdog" {
				t.Errorf("止めたサービスを起こし直していません: %v", svc.calls)
			}
		})
	}
}

// 入れ替えたがサービスが起きないときは、成功と言わない。
func TestServiceThatDoesNotStayUpIsReported(t *testing.T) {
	r := newRHEL(t)
	svc := newFakeService("edr-watchdog")
	svc.staysUp = false

	res, err := Run(r.plan(), opts(svc))
	if err == nil {
		t.Fatal("サービスが動いていないのに成功しました")
	}
	if got := outcome(t, err); got != NotRunning {
		t.Errorf("Outcome=%d, want NotRunning", got)
	}
	if res == nil || res.Backup == "" || !strings.Contains(err.Error(), res.Backup) {
		t.Errorf("戻し方（退避した本体）が示されていません: %v", err)
	}
}

// 動いていなかった端末でも、最後は起こす（入れ替えの目的は動かすこと）。
func TestStartsFirstUnitWhenNothingWasRunning(t *testing.T) {
	r := newRHEL(t)
	svc := newFakeService()
	res, err := Run(r.plan(), opts(svc))
	if err != nil {
		t.Fatalf("失敗しました: %v", err)
	}
	for _, c := range svc.calls {
		if strings.HasPrefix(c, "stop ") {
			t.Errorf("動いていないサービスを止めました: %v", svc.calls)
		}
	}
	if len(res.Started) != 1 || res.Started[0] != "edr-watchdog" {
		t.Errorf("Started=%v", res.Started)
	}
}

func TestNormalizeDigest(t *testing.T) {
	d := digest(newBin)
	for _, in := range []string{d, strings.ToUpper(d), "sha256:" + d, "  " + d + "\n"} {
		if got, err := NormalizeDigest(in); err != nil || got != d {
			t.Errorf("NormalizeDigest(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", d[:63], d + "0", "zz" + d[2:]} {
		if _, err := NormalizeDigest(in); err == nil {
			t.Errorf("NormalizeDigest(%q) を受け付けました", in)
		}
	}
}

// **ディレクトリをまたいで rename しない。** systemd の ReadWritePaths は同じ
// ファイルシステムでも別マウントに見せるので、またぐと EXDEV になる
// （2026-09-08、検証端末で自動更新が一度も成立していなかった原因）。
// 許すのは同じディレクトリの中と、dataDir からその直下の退避先への移動だけ。
func TestNeverRenamesAcrossDirectories(t *testing.T) {
	r := newRHEL(t)
	orig := rename
	t.Cleanup(func() { rename = orig })
	var renames []string
	rename = func(oldpath, newpath string) error {
		renames = append(renames, oldpath+" -> "+newpath)
		od, nd := filepath.Dir(oldpath), filepath.Dir(newpath)
		if od != nd && !(filepath.Dir(nd) == od && strings.HasPrefix(filepath.Base(nd), "install-binary-")) {
			return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: errors.New("invalid cross-device link")}
		}
		return orig(oldpath, newpath)
	}
	if _, err := Run(r.plan(), opts(newFakeService("edr-watchdog"))); err != nil {
		t.Fatalf("失敗しました（またいだ rename があります）: %v\n%s", err, strings.Join(renames, "\n"))
	}
	// 入れる実体は写すだけで、動かさない（操作者の手元に残す）。
	if got := read(t, r.source); got != string(newBin) {
		t.Errorf("入れる実体が変わりました: %q", got)
	}
}

// restorecon が失敗しても入れ替えは続け、警告として残す。
// SELinux が無い端末では「直した」と言わない。
func TestRelabel(t *testing.T) {
	r := newRHEL(t)
	o := opts(newFakeService("edr-watchdog"))
	o.Relabel = func(string) error { return errors.New("restorecon: permission denied") }
	res, err := Run(r.plan(), o)
	if err != nil {
		t.Fatalf("restorecon の失敗で止まりました: %v", err)
	}
	if res.RelabelWarning == nil {
		t.Error("restorecon の失敗が結果に残っていません")
	}

	r = newRHEL(t)
	o.Relabel = func(string) error { return ErrNoSELinux }
	res, err = Run(r.plan(), o)
	if err != nil || res.RelabelWarning != nil {
		t.Errorf("SELinux が無いことを失敗扱いしました: %v %v", err, res.RelabelWarning)
	}
}

// 同じ秒に 2 回流しても、先の回の退避（もとの旧版）を潰さない。
// hard link を張れない FS（写しで退避する）でも同じこと。
func TestSameSecondRunsKeepEarlierBackup(t *testing.T) {
	for _, noLink := range []bool{false, true} {
		t.Run(fmt.Sprintf("noLink=%v", noLink), func(t *testing.T) {
			r := newRHEL(t)
			if noLink {
				// 退避は link が使えないとき写す。同じ秒の 2 回目が O_TRUNC で
				// 写すと、1 回目の退避が上書きされる。
				orig := link
				t.Cleanup(func() { link = orig })
				link = func(_, _ string) error { return errors.New("operation not permitted") }
			}
			svc := newFakeService("edr-watchdog")
			first, err := Run(r.plan(), opts(svc))
			if err != nil {
				t.Fatalf("1 回目: %v", err)
			}
			third := []byte("NEW-AGENT-1.4.22")
			must(t, os.WriteFile(r.source, third, 0o644))
			must(t, os.WriteFile(filepath.Join(r.dataDir, ".update-pending"), []byte("again"), 0o644))
			p := r.plan()
			p.ExpectSHA256 = digest(third)
			second, err := Run(p, opts(svc))
			if err != nil {
				t.Fatalf("2 回目: %v", err)
			}
			if first.Backup == second.Backup || first.SetAsideDir == second.SetAsideDir {
				t.Fatalf("同じ名前に退避しました: %s / %s", second.Backup, second.SetAsideDir)
			}
			if got := read(t, first.Backup); got != string(oldBin) {
				t.Errorf("1 回目の退避（もとの旧版）が潰されました: %q", got)
			}
			if got := read(t, second.Backup); got != string(newBin) {
				t.Errorf("2 回目の退避 = %q, want %q", got, newBin)
			}
			if got := read(t, filepath.Join(second.SetAsideDir, ".update-pending")); got != "again" {
				t.Errorf("2 回目の退避先 = %q", got)
			}
		})
	}
}

// 置かれたままの更新が「在るか分からない」ときは、片付けたと言わずに戻す。
// 無いものとして進めると、残っていた場合に 10-01 と同じことが起きる。
func TestUnreadableMarkerIsNotTreatedAsAbsent(t *testing.T) {
	r := newRHEL(t)
	orig := lstat
	t.Cleanup(func() { lstat = orig })
	lstat = func(name string) (os.FileInfo, error) {
		if filepath.Base(name) == ".update-attempts" {
			return nil, &os.PathError{Op: "lstat", Path: name, Err: errors.New("permission denied")}
		}
		return orig(name)
	}
	_, err := Run(r.plan(), opts(newFakeService("edr-watchdog")))
	if err == nil {
		t.Fatal("確かめられない印を無いものとして成功しました")
	}
	if got := outcome(t, err); got != RolledBack {
		t.Errorf("Outcome=%d, want RolledBack: %v", got, err)
	}
	if got := read(t, r.target); got != string(oldBin) {
		t.Errorf("実体が戻っていません: %q", got)
	}
	if got := read(t, filepath.Join(r.dataDir, ".update-pending")); got != `{"version":"1.4.20"}` {
		t.Errorf("移した印が戻っていません: %q", got)
	}
}

// Windows の印の名前（edr-agent.new.exe）で退避すること。
func TestRunSetsAsideWindowsStagedName(t *testing.T) {
	r := newRHEL(t)
	must(t, os.Rename(filepath.Join(r.dataDir, "edr-agent.new"), filepath.Join(r.dataDir, "edr-agent.new.exe")))
	o := opts(newFakeService("EDRWatchdog"))
	o.GOOS = "windows"
	p := r.plan()
	p.Units = []string{"EDRWatchdog"}
	res, err := Run(p, o)
	if err != nil {
		t.Fatalf("失敗しました: %v", err)
	}
	if got := read(t, filepath.Join(res.SetAsideDir, "edr-agent.new.exe")); got != string(staged) {
		t.Errorf("edr-agent.new.exe を退避していません: %q", got)
	}
}

// Prepare（Windows の DACL の写し）は、止める前に、写しと元の実体を渡して呼ぶ。
// 巻き戻しで退避から写し直すときは、退避した本体を元として呼ぶ。
func TestPrepareIsCalledBeforeStopAndOnRollback(t *testing.T) {
	r := newRHEL(t)
	svc := newFakeService("edr-watchdog")
	var calls []string
	o := opts(svc)
	o.Prepare = func(staged, original string) error {
		if len(svc.calls) > 1 && calls == nil {
			t.Errorf("止めた後で呼ばれました: %v", svc.calls)
		}
		calls = append(calls, filepath.Base(staged)+" <- "+filepath.Base(original)+" ("+read(t, original)+")")
		return nil
	}
	// 入れ替えた後、印を移すところで落として巻き戻させる。
	orig := lstat
	t.Cleanup(func() { lstat = orig })
	lstat = func(name string) (os.FileInfo, error) {
		if filepath.Base(name) == ".update-attempts" {
			return nil, errors.New("permission denied")
		}
		return orig(name)
	}
	_, err := Run(r.plan(), o)
	if err == nil || outcome(t, err) != RolledBack {
		t.Fatalf("巻き戻しになっていません: %v", err)
	}
	want := []string{
		"edr-agent.install-tmp <- edr-agent (" + string(oldBin) + ")",
		"edr-agent.install-tmp <- edr-agent.bak-" + tsSuffix + " (" + string(oldBin) + ")",
	}
	if strings.Join(calls, "\n") != strings.Join(want, "\n") {
		t.Errorf("Prepare の呼ばれ方:\n%s\nwant:\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
}

// Prepare が失敗したら何も変えない（サービスにも触らない）。
func TestPrepareFailureChangesNothing(t *testing.T) {
	r := newRHEL(t)
	before := tree(t, r.root)
	svc := newFakeService("edr-watchdog")
	o := opts(svc)
	o.Prepare = func(string, string) error { return errors.New("access denied") }
	_, err := Run(r.plan(), o)
	if err == nil || outcome(t, err) != Unchanged {
		t.Fatalf("Outcome が Unchanged ではありません: %v", err)
	}
	if len(svc.calls) != 0 {
		t.Errorf("サービスに触りました: %v", svc.calls)
	}
	if after := tree(t, r.root); after != before {
		t.Errorf("端末が変わりました:\n--- before\n%s\n--- after\n%s", before, after)
	}
}
