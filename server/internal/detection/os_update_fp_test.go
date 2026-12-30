package detection

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/detection/rules"
)

// OS の自動更新（unattended-upgrade）では鳴らさず、同じ道具を使った攻撃では鳴らすこと。
//
// 鳴らない側は検証 EC2 の実イベント（2026-12-30 06:31〜06:38Z、カーネル 6.8.0-1076 への
// 更新と 6.8.0-1063 の削除）から写した。

const (
	installChain = "/usr/bin/run-parts /usr/bin/dash /usr/bin/dash /usr/bin/dpkg /usr/bin/python3.10 /usr/bin/python3.10 /usr/bin/dash /usr/bin/dash"
	removeChain  = "/usr/sbin/grub-mkconfig /usr/bin/run-parts /var/lib/dpkg/info/linux-image-6.8.0-1063-aws.postrm /usr/bin/dpkg /usr/bin/python3.10 /usr/bin/python3.10 /usr/bin/dash /usr/bin/dash"
	manDBChain   = "/var/lib/dpkg/info/man-db.postinst /usr/bin/dpkg /usr/bin/python3.10 /usr/bin/unattended-upgrade /usr/lib/apt/apt.systemd.daily /usr/lib/apt/apt.systemd.daily"
	debconfChain = "/usr/bin/dpkg /usr/bin/python3.10 /usr/bin/python3.10 /usr/bin/dash /usr/bin/dash"
	shellChain   = "/usr/bin/bash /usr/sbin/sshd"
)

type osUpdateCase struct {
	image, cmd, user, ancestry string
	want                       bool
}

func (c osUpdateCase) event() map[string]interface{} {
	return map[string]interface{}{
		"type": "process", "agent_id": "a1", "platform": "linux", "action": "create", "pid": 10,
		"image_path": c.image, "command_line": c.cmd, "username": c.user, "ancestry": c.ancestry,
		"ancestor_images": strings.Fields(c.ancestry),
	}
}

func builtinFires(ev *SigmaEvaluator, title string, event map[string]interface{}) bool {
	for _, m := range ev.EvaluateEvent(event) {
		if m.RuleTitle == title {
			return true
		}
	}
	return false
}

func bootloaderCases() []osUpdateCase {
	const root = "root"
	return []osUpdateCase{
		{"/etc/kernel/postinst.d/zz-update-grub", "/bin/sh /etc/kernel/postinst.d/zz-update-grub 6.8.0-1076-aws /boot/vmlinuz-6.8.0-1076-aws", root, installChain, false},
		{"/etc/kernel/postrm.d/zz-update-grub", "/bin/sh /etc/kernel/postrm.d/zz-update-grub 6.8.0-1063-aws /boot/vmlinuz-6.8.0-1063-aws", root, removeChain, false},
		{"/usr/bin/which", "/bin/sh /usr/bin/which update-grub", root, installChain, false},
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", root, installChain, false},
		{"/usr/sbin/grub-mkconfig", "/bin/sh /usr/sbin/grub-mkconfig -o /boot/grub/grub.cfg", root, installChain, false},
		{"/usr/bin/basename", "basename /usr/sbin/grub-mkconfig", root, removeChain, false},
		{"/usr/sbin/grub-probe", "grub-probe --target=abstraction /boot/grub", root, removeChain, false},
		{"/usr/sbin/grub-probe", "grub-probe --target=fs /boot/grub", root, removeChain, false},
		{"/usr/bin/rm", "rm -f /boot/grub/grub.cfg.new", root, removeChain, false},
		{"/usr/bin/grub-script-check", "/usr/bin/grub-script-check /boot/grub/grub.cfg.new", root, removeChain, false},
		{"/usr/bin/grep", "grep -q osprober /boot/grub/grub.cfg", root, removeChain, false},
		{"/usr/bin/grep", "grep ^password /boot/grub/grub.cfg.new", root, removeChain, false},
		{"/usr/bin/chmod", "chmod 444 /boot/grub/grub.cfg.new", root, removeChain, false},
		{"/usr/bin/cat", "cat /boot/grub/grub.cfg.new", root, removeChain, false},

		// 更新の系統に居ない
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", root, shellChain, true},
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", root, "", true},
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", root, "/tmp/usr/bin/run-parts /tmp/usr/bin/dpkg", true},
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", root, "/usr/bin/run-parts /usr/bin/dpkg-evil", true},
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", root, "/usr/bin/run-parts /tmp/usr/bin/dpkg /usr/bin/bash", true},
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", root, "/tmp/usr/bin/run-parts /usr/bin/dpkg", true},
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", root, "/usr/bin/run-parts /usr/bin/dpkg", false},
		{"/usr/sbin/update-grub", "/bin/sh /usr/sbin/update-grub", "www-data", installChain, true},
		// 系統は更新でも、決まった形ではない（細工されたパッケージや、置かれたフック）
		{"/usr/sbin/grub-install", "grub-install --efi-directory=/tmp/x /dev/sda", root, installChain, true},
		{"/usr/bin/cp", "cp /tmp/evil.cfg /boot/grub/grub.cfg", root, installChain, true},
		{"/usr/sbin/grub-mkconfig", "/bin/sh /usr/sbin/grub-mkconfig -o /boot/grub/grub.cfg; cp /tmp/x /boot/grub/grub.cfg", root, installChain, true},
		{"/usr/bin/cat", "cat /boot/grub/grub.cfg.new\ncp /tmp/x /boot/grub/grub.cfg", root, removeChain, true},
		{"/usr/bin/rm", "rm -f /boot/grub/grub.cfg", root, removeChain, true},
	}
}

func TestBootloaderRulesIgnoreKernelPackageUpdates(t *testing.T) {
	ev := NewSigmaEvaluator()
	LoadBuiltinRules(ev)
	content := rulepackRuleContent(t, "Bootloader or Boot Configuration Tampering (DB)")
	api := NewSigmaEvaluator()
	if err := api.LoadRule(content); err != nil {
		t.Fatal(err)
	}
	detect := rules.NewRuleEngine()
	detect.LoadRules([]*rules.DetectionRule{{ID: "b", Name: "b", Type: "sigma", Enabled: true, Severity: 8, Content: content}})
	for _, c := range bootloaderCases() {
		event := c.event()
		addPipelineSigmaAliases(event)
		if got := builtinFires(ev, "Bootloader or Boot Configuration Tampering", event); got != c.want {
			t.Errorf("組み込み: 発火 = %v, want %v\n  %s | %s", got, c.want, c.cmd, c.ancestry)
		}
		if got := len(api.EvaluateEvent(event)) > 0; got != c.want {
			t.Errorf("DB 版 server-api: 発火 = %v, want %v\n  %s | %s", got, c.want, c.cmd, c.ancestry)
		}
		checkDetect(t, detect, c)
	}
	// Windows の側は変えていない。
	win := map[string]interface{}{"type": "process", "platform": "windows", "image_path": `C:\Windows\System32\bcdedit.exe`,
		"command_line": "bcdedit.exe /set {default} recoveryenabled no"}
	addPipelineSigmaAliases(win)
	if !builtinFires(ev, "Bootloader or Boot Configuration Tampering", win) {
		t.Error("bcdedit で鳴らない")
	}
}

func checkDetect(t *testing.T, detect *rules.RuleEngine, c osUpdateCase) {
	t.Helper()
	m, err := detect.Evaluate(context.Background(), map[string]interface{}{
		"type": "process", "agent_id": "a1", "platform": "linux", "imagePath": c.image, "commandLine": c.cmd,
		"username": c.user, "ancestry": c.ancestry})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(m) > 0; got != c.want {
		t.Errorf("server-detect: 発火 = %v, want %v\n  %s | %s", got, c.want, c.cmd, c.ancestry)
	}
}

func TestDiskWipeRuleIgnoresInitramfsScratchDir(t *testing.T) {
	ev := NewSigmaEvaluator()
	LoadBuiltinRules(ev)
	for _, c := range []struct {
		image, cmd string
		want       bool
	}{
		{"/usr/bin/rm", "rm -rf /var/tmp/mkinitramfs_Hr9aoH", false},
		{"/usr/bin/rm", "rm -rf /var/tmp/mkinitramfs-OL_fs64SU", false},
		{"/usr/bin/rm", "rm -rf /var/tmp/mkinitramfs-MAIN_NN4sEw", false},

		{"/usr/bin/rm", "rm -rf /var", true},
		{"/usr/bin/rm", "rm -rf /var/lib", true},
		{"/usr/bin/rm", "rm -rf /var/tmp/mkinitramfs_a /etc", true},
		{"/usr/bin/rm", "rm -rf /var/tmp/mkinitramfs_a/../../lib", true},
		{"/usr/bin/rm", "rm -rf /var/tmp/mkinitramfs_a\n/var/lib", true},
		{"/bin/sh", "sh -c rm -rf /var/tmp/mkinitramfs_a; rm -rf /var/lib", true},
		{"/usr/bin/shred", "rm -rf /var/tmp/mkinitramfs_a", true}, // tools の側は外さない
	} {
		event := osUpdateCase{image: c.image, cmd: c.cmd, user: "root"}.event()
		addPipelineSigmaAliases(event)
		if got := builtinFires(ev, "Linux Destructive Disk/File Wipe", event); got != c.want {
			t.Errorf("発火 = %v, want %v: %s", got, c.want, c.cmd)
		}
	}
}

func TestEnvShellRuleNeedsAWholeShellName(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	content := rulepackRuleContent(t, "Shell Invocation via Env Command - Linux")
	api := NewSigmaEvaluator()
	if err := api.LoadRule(content); err != nil {
		t.Fatal(err)
	}
	detect := rules.NewRuleEngine()
	detect.LoadRules([]*rules.DetectionRule{{ID: "e", Name: "e", Type: "sigma", Enabled: true, Severity: 7, Content: content}})
	for _, c := range []osUpdateCase{
		{"/usr/bin/env", "env --unset=LD_PRELOAD ldd /usr/bin/sha512sum", "root", "", false},
		{"/usr/bin/env", "env /usr/bin/shuf /tmp/x", "root", "", false},
		{"/usr/bin/env", "env /bin/sh", "root", "", true},
		{"/usr/bin/env", "env /bin/bash -p", "root", "", true},
		{"/usr/bin/env", `env "/bin/zsh"`, "root", "", true},
		{"/usr/bin/env", "env /usr/bin/fish", "root", "", true},
		{"/usr/bin/env", "env -i /bin/dash -c id", "root", "", true},
		{"/usr/bin/env", "env /bin/sh; sha512sum", "root", "", true},
		{"/usr/bin/env", "env /usr/bin/sha512sum /bin/bash", "root", "", true},
		{"/usr/bin/cat", "cat /bin/sh", "root", "", false},
	} {
		event := c.event()
		addPipelineSigmaAliases(event)
		if got := len(api.EvaluateEvent(event)) > 0; got != c.want {
			t.Errorf("server-api: 発火 = %v, want %v: %s", got, c.want, c.cmd)
		}
		checkDetect(t, detect, c)
	}
}

// shadowRead は届くままの形の読み取り。系統は載っていない。
func shadowRead(agent, process, user string, pid int) map[string]any {
	e := map[string]any{
		"type": "file", "platform": "linux", "agent_id": agent, "pid": pid, "path": "/etc/shadow",
		"operation": "FILE_ACTION_ACCESS", "process_name": process, "username": user,
	}
	addPipelineSigmaAliases(e)
	return e
}

func processStart(agent, image, ancestry string, pid int) map[string]any {
	return map[string]any{"type": "process", "agent_id": agent, "pid": pid, "image_path": image, "ancestry": ancestry}
}

func TestShadowRuleIgnoresPackageScriptsStartedByDpkg(t *testing.T) {
	ev := NewSigmaEvaluator()
	LoadBuiltinRules(ev)
	for _, c := range []struct {
		name, process, user, ancestry string
		want                          bool
	}{
		{"man-db の更新", "perl", "root", manDBChain, false},
		{"debconf の画面", "frontend", "root", debconfChain, false},
		{"カーネルの削除", "frontend", "root", "/var/lib/dpkg/info/linux-image-6.8.0-1063-aws.prerm " + debconfChain, false},
		{"rsyslog の更新", "adduser", "root", "/var/lib/dpkg/info/rsyslog.postinst " + debconfChain, false},

		{"手で動かした perl", "perl", "root", shellChain, true},
		{"系統が分からない perl", "perl", "root", "", true},
		{"別のパッケージの perl", "perl", "root", "/var/lib/dpkg/info/evil.postinst " + debconfChain, true},
		{"置き場所を騙った perl", "perl", "root", "/tmp/var/lib/dpkg/info/man-db.postinst /usr/bin/dpkg", true},
		{"更新の中の cat", "cat", "root", manDBChain, true},
		{"更新の中の sh", "sh", "root", debconfChain, true},
		{"手で動かした adduser", "adduser", "root", shellChain, true},
		{"root でない frontend", "frontend", "www-data", debconfChain, true},
		{"置き場所を騙った dpkg", "frontend", "root", "/tmp/usr/bin/dpkg /usr/bin/bash", true},
	} {
		r := newParentResolver()
		r.enrich(processStart("a1", "/usr/bin/x", c.ancestry, 10))
		event := shadowRead("a1", c.process, c.user, 10)
		r.enrich(event)
		addPipelineSigmaAliases(event)
		if got := builtinFires(ev, "Suspicious Read of /etc/shadow", event); got != c.want {
			t.Errorf("%s: 発火 = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAncestryIsAttachedOnlyToTheSameProcess(t *testing.T) {
	r := newParentResolver()
	r.enrich(processStart("a1", "/usr/bin/perl", manDBChain, 10))
	attached := func(agent string, pid int) string {
		e := shadowRead(agent, "perl", "root", pid)
		r.enrich(e)
		s, _ := e["ancestry"].(string)
		return s
	}
	for i := 1; i <= 2; i++ {
		if got := attached("a1", 10); got != manDBChain {
			t.Errorf("%d 回目: 同じ pid の読み取りに系統が付かない: %q", i, got)
		}
	}
	if attached("a2", 10) != "" || attached("a1", 11) != "" {
		t.Error("別の端末・別の pid に系統が付いた")
	}
	write := shadowRead("a1", "perl", "root", 10)
	write["operation"] = "FILE_ACTION_MODIFY"
	r.enrich(write)
	if write["ancestry"] != nil {
		t.Error("読み取り以外に系統が付いた")
	}
	// pid の使い回し: 新しい起動に系統が無ければ、前の持ち主の系統を引き継がない。
	r.enrich(processStart("a1", "/usr/bin/perl", "", 10))
	if attached("a1", 10) != "" {
		t.Error("前の持ち主の系統が残った")
	}
	// 古くなった系統は付けない。
	r.enrich(processStart("a1", "/usr/bin/perl", manDBChain, 10))
	entry := r.agents["a1"][10]
	entry.ancestryAt = time.Now().Add(-ancestryTTL - time.Second)
	r.agents["a1"][10] = entry
	if attached("a1", 10) != "" {
		t.Error("期限を過ぎた系統が付いた")
	}
}

func TestShadowReadWaitsForItsProcessEvent(t *testing.T) {
	r := newParentResolver()
	go func() {
		time.Sleep(100 * time.Millisecond)
		r.enrich(processStart("a1", "/usr/bin/perl", manDBChain, 10))
	}()
	event := shadowRead("a1", "perl", "root", 10)
	r.waitForAncestry(context.Background(), event)
	r.enrich(event)
	if event["ancestry"] != manDBChain {
		t.Fatal("後から届いた起動イベントの系統が付かない")
	}

	quick := func(name string, e map[string]any) {
		t.Helper()
		start := time.Now()
		r.waitForAncestry(context.Background(), e)
		if d := time.Since(start); d > ancestryWait/2 {
			t.Errorf("%s: %v 待った。待たずに評価するはず", name, d)
		}
	}
	quick("cat の読み取り", shadowRead("a1", "cat", "root", 99))
	quick("系統が分かっている", shadowRead("a1", "perl", "root", 10))
	for i := 0; i < ancestryWaiters; i++ {
		r.waiters <- struct{}{}
	}
	quick("待ちの枠が埋まっている", shadowRead("a1", "perl", "root", 98))
	for i := 0; i < ancestryWaiters; i++ {
		<-r.waiters
	}

	start := time.Now()
	r.waitForAncestry(context.Background(), shadowRead("a1", "perl", "root", 97))
	if d := time.Since(start); d < ancestryWait || d > 2*ancestryWait {
		t.Errorf("届かないときに %v 待った。上限は %v", d, ancestryWait)
	}
}
