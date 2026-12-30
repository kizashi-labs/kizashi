//go:build linux

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"

	"github.com/edr-platform/agent/internal/installbinary"
)

// newInstallBinarySystem は systemd と SELinux の手当てを組む。
func newInstallBinarySystem() (*installBinarySystem, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("root で実行してください（sudo edr-agent install-binary …）")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return nil, errors.New("systemctl が見つかりません（systemd 以外の端末にはまだ対応していません）")
	}
	return &installBinarySystem{
		service: systemdService{},
		relabel: restorecon,
		show:    systemdShow,
	}, nil
}

type systemdService struct{}

func (systemdService) IsActive(name string) (bool, error) {
	// is-active は動いていなければ 0 以外で終わる。それは誤りではない。
	out, _ := exec.Command("systemctl", "is-active", name).Output() // #nosec G204 -- unit 名は操作者の指定か固定の候補
	switch strings.TrimSpace(string(out)) {
	case "active", "activating", "reloading":
		return true, nil
	case "":
		return false, fmt.Errorf("systemctl is-active %s が何も返しませんでした", name)
	}
	return false, nil
}

func (systemdService) Stop(name string) error  { return systemctl("stop", name) }
func (systemdService) Start(name string) error { return systemctl("start", name) }

func systemctl(verb, name string) error {
	out, err := exec.Command("systemctl", verb, name).CombinedOutput() // #nosec G204 -- 同上
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w: %s", verb, name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func systemdShow(name string) (installbinary.UnitInfo, error) {
	out, err := exec.Command("systemctl", "show", name, // #nosec G204 -- 同上
		"-p", "LoadState", "-p", "ActiveState", "-p", "ExecStart").Output()
	if err != nil {
		return installbinary.UnitInfo{}, err
	}
	return installbinary.ParseShow(name, string(out)), nil
}

// restorecon は入れ替えた実体の SELinux ラベルを直す。
//
// 同じディレクトリで作ったファイルはディレクトリの既定ラベルを受け継ぐが、
// それがポリシーの期待（/opt/edr-agent/edr-agent → bin_t など）と同じとは
// 限らない。**ラベルが違うと systemd が exec できず、サービスが起動しない。**
// SELinux が無効な端末では何もしない。
func restorecon(path string) error {
	_, err := os.Stat("/sys/fs/selinux/enforce")
	if errors.Is(err, fs.ErrNotExist) {
		return installbinary.ErrNoSELinux
	}
	if err != nil {
		return fmt.Errorf("SELinux の状態を確認できません: %w", err)
	}
	if _, err := exec.LookPath("restorecon"); err != nil {
		return errors.New("SELinux が有効ですが restorecon が見つかりません（policycoreutils）")
	}
	out, err := exec.Command("restorecon", "-v", path).CombinedOutput() // #nosec G204 -- 入れ替え先
	if err != nil {
		return fmt.Errorf("restorecon %s: %w: %s", path, err, strings.TrimSpace(string(out)))
	}
	return nil
}
