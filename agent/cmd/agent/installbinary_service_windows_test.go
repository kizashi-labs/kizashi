//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/edr-platform/agent/internal/installbinary"
)

// helperServiceArg を付けて起動されたテストバイナリは、検査を走らせずに
// Windows サービスとして振る舞う（TestMain）。SCM に本物のサービスとして
// 登録し、**RUNNING のサービスの実体を入れ替える**経路を実機で通すため。
const helperServiceArg = "--installbinary-test-service"

func TestMain(m *testing.M) {
	for i, a := range os.Args {
		if a == helperServiceArg && i+1 < len(os.Args) {
			if err := svc.Run(os.Args[i+1], helperService{}); err != nil {
				os.Exit(3)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

// helperService は RUNNING を名乗り、止める要求が来るまで待つだけのサービス。
type helperService struct{}

func (helperService) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

// underWine は wine の上で走っているか。wine の SCM は Go のサービスを
// RUNNING にできない（START_PENDING のまま止められる。2026-10-05 に実測）。
func underWine() bool {
	h, err := windows.LoadLibrary("ntdll.dll")
	if err != nil {
		return false
	}
	_, err = windows.GetProcAddress(h, "wine_get_version")
	return err == nil
}

func fileDigest(t *testing.T, p string) string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// copyWithOverlay は src を dst へ写し、末尾に tag を足す。PE の末尾
// （最後のセクションより後ろ）は読み込まれないので、実行できるまま中身
// （ダイジェスト）だけが変わる —— 「同じプログラムの別の実体」を作る。
func copyWithOverlay(t *testing.T, src, dst, tag string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, append(b, []byte(tag)...), 0o755); err != nil {
		t.Fatal(err)
	}
}

func waitState(t *testing.T, s *mgr.Service, want svc.State, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		q, err := s.Query()
		if err != nil {
			t.Fatalf("サービスの状態を読めません: %v", err)
		}
		if q.State == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("サービスが %s 以内に状態 %d になりません（いまは %d）", within, want, q.State)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// **RUNNING のサービスが動かしている実体を入れ替える。** wine では確かめ
// られなかった部分（止めて Stopped を待つ・掴まれていた実体の置き換え・
// 起こし直して RUNNING に戻る）を、本物の SCM で通す。
func TestInstallBinarySwapsTheExecutableOfARunningService(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("サービスを登録するには管理者権限が要ります")
	}
	if underWine() {
		t.Skip("wine の SCM は Go のサービスを RUNNING にできません")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "edr-agent.exe")
	source := filepath.Join(dir, "edr-agent-new.exe")
	dataDir := filepath.Join(dir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	copyWithOverlay(t, self, target, "")
	copyWithOverlay(t, self, source, "INSTALL-BINARY-NEW")
	oldDigest, newDigest := fileDigest(t, target), fileDigest(t, source)
	if oldDigest == newDigest {
		t.Fatal("新旧の実体が同じです")
	}
	// 元の実体に明示的な権限を付けておく（入れ替えで引き継がれること）。
	setDACL(t, target, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)")
	for n, c := range map[string]string{".update-pending": "{}", ".update-attempts": `{"attempts":3}`, "edr-agent.new.exe": "STAGED"} {
		if err := os.WriteFile(filepath.Join(dataDir, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	name := fmt.Sprintf("EDRInstallBinaryTest%d", os.Getpid())
	m, err := mgr.Connect()
	if err != nil {
		t.Fatalf("SCM へ接続できません: %v", err)
	}
	defer m.Disconnect()
	s, err := m.CreateService(name, target, mgr.Config{
		DisplayName: "EDR install-binary test " + name,
		StartType:   mgr.StartManual,
	}, helperServiceArg, name)
	if err != nil {
		t.Fatalf("サービスを登録できません: %v", err)
	}
	t.Cleanup(func() {
		_, _ = s.Control(svc.Stop)
		time.Sleep(500 * time.Millisecond)
		_ = s.Delete()
		s.Close()
	})
	if err := s.Start(); err != nil {
		t.Fatalf("サービスを起動できません: %v", err)
	}
	waitState(t, s, svc.Running, 30*time.Second)

	// 実行時と同じ読み方で、登録内容から入れ替え先を読めること。
	u, err := scmShow(name)
	if err != nil {
		t.Fatal(err)
	}
	if !u.Loaded || !u.Active || len(u.Argv) == 0 || !samePathWin(u.Argv[0], target) {
		t.Fatalf("登録内容の読み取り = %+v（入れ替え先 %s）", u, target)
	}

	// 走っている間は、実体の上に置き換えられない（だから止める必要がある）。
	if err := os.Rename(source, target); err == nil {
		t.Fatal("走っているサービスの実体を置き換えられました。この検査の前提が崩れています")
	}

	res, err := installbinary.Run(installbinary.Plan{
		Source:       source,
		ExpectSHA256: newDigest,
		Target:       target,
		DataDir:      dataDir,
		Units:        []string{name},
	}, installbinary.Options{
		Service: scmService{stopTimeout: 60 * time.Second},
		Prepare: copyDACL,
		Settle:  2 * time.Second,
		Log:     slog.New(slog.NewTextHandler(os.Stderr, nil)),
		GOOS:    "windows",
	})
	if err != nil {
		t.Fatalf("入れ替えに失敗しました: %v", err)
	}
	if got := fileDigest(t, target); got != newDigest {
		t.Errorf("入れ替え先が新しい実体になっていません: %s", got)
	}
	if got := fileDigest(t, res.Backup); got != oldDigest {
		t.Errorf("退避が元の実体ではありません: %s", got)
	}
	if got := daclOf(t, target); !strings.Contains(got, "D:P") {
		t.Errorf("元の実体の権限が引き継がれていません: %s", got)
	}
	if b, err := os.ReadFile(filepath.Join(dataDir, "agent.sha256")); err != nil || string(b) != newDigest {
		t.Errorf("agent.sha256 = %q, %v", b, err)
	}
	for _, n := range []string{".update-pending", ".update-attempts", "edr-agent.new.exe"} {
		if _, err := os.Stat(filepath.Join(dataDir, n)); err == nil {
			t.Errorf("%s が残っています", n)
		}
	}
	// 起こし直したサービスが、新しい実体で RUNNING であること。
	waitState(t, s, svc.Running, 30*time.Second)
	if err := os.Rename(res.Backup, target); err == nil {
		t.Error("起こし直したはずのサービスが実体を掴んでいません（走っていない）")
	}
}

func samePathWin(a, b string) bool { return strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) }
