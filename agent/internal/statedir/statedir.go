// Package statedir decides where the agent keeps small pieces of state that
// must survive a restart, and reads and writes them there.
//
// ★★Why this is not simply the data directory. config.DataDir() is the config
// file's parent, and on the shipped Linux units that parent is read-only:
//
//	edr-agent-ebpf.service   --config /etc/edr-agent/config.prod.toml
//	                         ProtectSystem=full   → /etc read-only
//	                         ReadWritePaths=/var/log/edr-agent /var/lib/edr-agent /var/quarantine
//	edr-watchdog.service     --config /etc/edr/agent.toml
//	                         ProtectSystem=strict → everything read-only except
//	                         ReadWritePaths=/var/log/edr /var/run /var/quarantine/edr
//
// A save into the data directory therefore fails on every attempt there, while
// passing every unit test — which is how the memory ceiling's first attempt at
// persistence shipped (#2064, section 31-5-3). The units request
// StateDirectory=edr-agent, so systemd creates /var/lib/edr-agent, allows
// writing to it, and exports the path as $STATE_DIRECTORY.
//
// The data directory stays as the second candidate: it is the right place on
// Windows and macOS, and on a Linux box installed by install.sh rather than by
// these units. Reads try every candidate, so state written by an older build
// (data directory only) is still found after an upgrade.
package statedir

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Dirs lists the candidate directories, most authoritative first.
func Dirs(dataDir string) []string {
	var dirs []string
	if sd := strings.TrimSpace(os.Getenv("STATE_DIRECTORY")); sd != "" {
		// systemd may hand several paths, separated by os.PathListSeparator.
		// ★The separator must come from the OS, not be written out as ':' —
		// a literal breaks on Windows, and writing the test's path with a
		// drive letter broke on Linux (#2064, section 31-5-3).
		if first := strings.Split(sd, string(os.PathListSeparator))[0]; first != "" {
			dirs = append(dirs, first)
		}
	}
	if dataDir != "" {
		dirs = append(dirs, dataDir)
	}
	return dirs
}

// Write stores one file, trying each candidate until one accepts the write.
//
// ★"The directory exists" and "this unit may write to it" are different
// questions, and only the write answers the second one. Every failure is
// reported, so a box where none of the candidates is writable says so instead
// of looking saved.
//
// Mode 0600: none of this is secret, but a world-writable copy would let any
// local user change what the agent restores at boot.
func Write(dataDir, name string, body []byte) error {
	dirs := Dirs(dataDir)
	if len(dirs) == 0 {
		return fmt.Errorf("控えの置き場がありません（STATE_DIRECTORY もデータディレクトリも空）")
	}
	var errs []string
	for _, d := range dirs {
		if err := os.WriteFile(filepath.Join(d, name), body, 0o600); err == nil {
			return nil
		} else {
			errs = append(errs, d+": "+err.Error())
		}
	}
	return fmt.Errorf("どこにも控えられませんでした（%s）", strings.Join(errs, " / "))
}

// Read returns the first candidate's copy of the file.
//
// ★The bool distinguishes "nothing was ever written" from "an empty file",
// because every caller here turns the absence into a built-in default and must
// not mistake a zero value for a stored one.
func Read(dataDir, name string) ([]byte, bool) {
	for _, d := range Dirs(dataDir) {
		if b, err := os.ReadFile(filepath.Join(d, name)); err == nil {
			return b, true
		}
	}
	return nil, false
}
