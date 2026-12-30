package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/installbinary"
)

// launchd は macOS の launchd のシステムデーモンを読み、止めて起こす
// （installbinary.Service）。
//
// build tag を付けていないのは、**macOS の CI が PR では走らない**ため。
// launchctl を呼ぶだけなので、Linux でも偽の launchctl を相手に同じコードを
// 通して検査できる（installbinary_launchd_test.go）。組み立てと root の確認は
// installbinary_darwin.go にある。
//
// **止めるのは bootout（読み込みを外す）。** KeepAlive のジョブは kill しても
// launchd がすぐ起こし直すので、入れ替えの最中に旧版が上がってくる。
type launchd struct {
	dir         string // plist の置き場
	launchctl   string // launchctl のパス（検査で差し替える）
	stopTimeout time.Duration
}

func (l launchd) plistPath(label string) string { return filepath.Join(l.dir, label+".plist") }

// loaded はジョブが読み込まれているか。読み込まれていなければ launchctl print が失敗する。
func (l launchd) loaded(label string) (bool, string) {
	out, err := exec.Command(l.launchctl, "print", "system/"+label).CombinedOutput() // #nosec G204 -- ラベルは操作者の指定か固定の候補
	return err == nil, string(out)
}

func (l launchd) IsActive(label string) (bool, error) {
	ok, out := l.loaded(label)
	return ok && installbinary.LaunchctlRunning(out), nil
}

func (l launchd) Stop(label string) error {
	out, err := exec.Command(l.launchctl, "bootout", "system/"+label).CombinedOutput() // #nosec G204
	if err != nil {
		if ok, _ := l.loaded(label); ok {
			return fmt.Errorf("launchctl bootout system/%s: %w: %s", label, err, strings.TrimSpace(string(out)))
		}
	}
	// bootout はジョブの終了を待つが、待ち切らずに戻ることがある。外れるまで見る。
	deadline := time.Now().Add(l.stopTimeout)
	for {
		if ok, _ := l.loaded(label); !ok {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s が %s 以内に止まりませんでした", label, l.stopTimeout)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// Start は読み込まれていなければ bootstrap し、読み込まれていれば kickstart -k で
// 起こし直す（KeepAlive が止まっている・スロットルされているジョブを含む）。
func (l launchd) Start(label string) error {
	if ok, _ := l.loaded(label); ok {
		out, err := exec.Command(l.launchctl, "kickstart", "-k", "system/"+label).CombinedOutput() // #nosec G204
		if err != nil {
			return fmt.Errorf("launchctl kickstart -k system/%s: %w: %s", label, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	out, err := exec.Command(l.launchctl, "bootstrap", "system", l.plistPath(label)).CombinedOutput() // #nosec G204
	if err != nil {
		return fmt.Errorf("launchctl bootstrap system %s: %w: %s", l.plistPath(label), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// show はラベルの plist から起動コマンドを読む。plist が無いラベルは
// 「入っていない」として返す（systemd の LoadState=not-found と同じ扱い）。
func (l launchd) show(label string) (installbinary.UnitInfo, error) {
	p := l.plistPath(label)
	b, err := os.ReadFile(p) // #nosec G304 -- plist の置き場の固定の候補
	if errors.Is(err, fs.ErrNotExist) {
		return installbinary.UnitInfo{Name: label}, nil
	}
	if err != nil {
		return installbinary.UnitInfo{}, fmt.Errorf("%s を読めません: %w", p, err)
	}
	if strings.HasPrefix(string(b), "bplist") {
		// バイナリ形式（plutil や defaults で書き換えられた plist）は XML に直して読む。
		if b, err = exec.Command("plutil", "-convert", "xml1", "-o", "-", p).Output(); err != nil { // #nosec G204
			return installbinary.UnitInfo{}, fmt.Errorf("%s を XML に直せません: %w", p, err)
		}
	}
	argv, err := installbinary.ProgramArguments(b)
	if err != nil {
		return installbinary.UnitInfo{}, fmt.Errorf("%s: %w", p, err)
	}
	active, _ := l.IsActive(label)
	return installbinary.UnitInfo{Name: label, Loaded: true, Active: active, Argv: argv}, nil
}
