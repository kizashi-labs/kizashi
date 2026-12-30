package collector

import "strings"

// This file holds the Windows memory-scan allowlist decision as plain string
// logic, with no build tag, so it is tested on every OS (the scanner that calls
// it, memory_scan_windows.go, only builds on Windows).
//
// Why the path: the Windows scanner used to skip a process whenever its image
// name (from the process snapshot) was on memoryScanAllowlist — chrome.exe,
// node.exe, java.exe and so on — wherever the executable lived. A process
// cannot rename itself on Windows, but anyone can name a file chrome.exe: copy
// a loader to %TEMP%\chrome.exe and the whole memory scan (RWX, unbacked
// regions and the YARA content scan) never looked at it. The name now only
// narrows the candidates; the executable's full path decides.

// winTrustedRoots are the directories whose contents only administrators can
// write on a default install. All values are lower-case, use '\' and have no
// trailing separator.
type winTrustedRoots struct {
	// programDirs are %ProgramFiles%, %ProgramFiles(x86)% and %ProgramW6432%:
	// creating a file under them needs administrator rights by default (the
	// Users group has read & execute only), which is why per-machine installers
	// run elevated. Anything beneath them is trusted.
	programDirs []string
	// systemRoot is %SystemRoot%. Unlike the program directories it is NOT
	// trusted as a whole: several of its subdirectories are writable by any
	// user (Windows\Temp, Windows\Tasks, System32\spool\drivers\color,
	// System32\Tasks …), so only the exact directories in winSystemRuntimeDirs
	// are trusted.
	systemRoot string
	// usersDir is %SystemDrive%\Users, the profile root, for the per-user
	// installs in winPerUserRuntimePaths.
	usersDir string
}

// winSystemRuntimeDirs are the directories below %SystemRoot% that hold an
// allowlisted runtime (powershell_ise.exe ships there) and are themselves
// TrustedInstaller-owned, not user-writable. Only the exact directory counts,
// never its subdirectories.
var winSystemRuntimeDirs = []string{
	`\system32\windowspowershell\v1.0`,
	`\syswow64\windowspowershell\v1.0`,
}

// winPerUserRuntimePaths are per-user install locations of allowlisted runtimes,
// as the path below a profile (C:\Users\<name>). The user can write these —
// that is how a per-user install updates itself without elevation — so an
// attacker running as that user could place a file here. They are accepted
// because refusing them brings back the JIT findings of every per-user Chrome
// and VS Code install, and because the exact vendor path is far narrower than
// "anywhere": %TEMP%, Downloads and the rest of the profile no longer qualify.
// This is the residual gap; checking the Authenticode signer would close it
// (debt ledger P5-49).
var winPerUserRuntimePaths = []string{
	`\appdata\local\google\chrome\application\chrome.exe`,
	`\appdata\local\programs\microsoft vs code\code.exe`,
	`\appdata\local\mozilla firefox\firefox.exe`,
}

// winSharedProfiles are directories under C:\Users that any user can write.
var winSharedProfiles = map[string]bool{"public": true, "all users": true}

// newWinTrustedRoots builds the roots from the environment values. Empty ones
// fall back to the defaults, so a missing variable narrows nothing it should
// not: the defaults are themselves admin-only.
func newWinTrustedRoots(programFiles, programFilesX86, programW6432, systemRoot, systemDrive string) winTrustedRoots {
	norm := func(s, def string) string {
		if s == "" {
			s = def
		}
		return strings.TrimRight(normalizeWinPath(s), `\`)
	}
	r := winTrustedRoots{
		systemRoot: norm(systemRoot, `C:\Windows`),
		usersDir:   norm(systemDrive, `C:`) + `\users`,
	}
	seen := map[string]bool{}
	for _, d := range []struct{ v, def string }{
		{programFiles, `C:\Program Files`},
		{programFilesX86, `C:\Program Files (x86)`},
		{programW6432, `C:\Program Files`},
	} {
		p := norm(d.v, d.def)
		if !seen[p] {
			seen[p] = true
			r.programDirs = append(r.programDirs, p)
		}
	}
	return r
}

// normalizeWinPath lower-cases a Windows path (the file system is
// case-insensitive), turns '/' into '\' and strips the \\?\ prefix
// QueryFullProcessImageName can return for long paths.
func normalizeWinPath(p string) string {
	p = strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	return strings.TrimPrefix(p, `\\?\`)
}

// skipWindowsMemoryScan reports whether the Windows memory scan may skip a
// process. name is the image name from the process snapshot; image is its full
// path from QueryFullProcessImageName, or "" when it could not be read.
//
// Both must agree: name narrows the candidates (so the agent opens no extra
// handle for processes that are not runtimes), and the executable must be an
// allowlisted runtime in a location only an administrator can write — or one
// of the per-user vendor paths above. When the path cannot be read the
// process is scanned: an unreadable path is no evidence that it is the runtime.
func skipWindowsMemoryScan(name, image string, roots winTrustedRoots) bool {
	if !isMemoryScanAllowlisted(strings.ToLower(name)) {
		return false
	}
	p := normalizeWinPath(image)
	// A drive-letter absolute path only. UNC and device paths (\\server\share,
	// \device\…) are never trusted, nor is anything with a relative step: the
	// prefixes below would not mean what they say.
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' ||
		strings.Contains(p, `\..\`) || strings.Contains(p, `\.\`) || strings.HasSuffix(p, `\..`) {
		return false
	}
	i := strings.LastIndexByte(p, '\\')
	dir, base := p[:i], p[i+1:]
	// The file itself must be the runtime, not only the snapshot name.
	if !strings.HasSuffix(base, ".exe") || !memoryScanAllowlist[base] {
		return false
	}
	for _, d := range roots.programDirs {
		if strings.HasPrefix(p, d+`\`) {
			return true
		}
	}
	for _, d := range winSystemRuntimeDirs {
		if dir == roots.systemRoot+d {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(p, roots.usersDir+`\`); ok {
		// C:\Users\<profile>\<vendor path>: exactly one component for the
		// profile, so C:\Users\<name>\x\AppData\… does not pass. Public (and
		// All Users, a junction to ProgramData) are writable by every user, so
		// they are no one's profile.
		if j := strings.IndexByte(rest, '\\'); j > 0 && !winSharedProfiles[rest[:j]] {
			for _, v := range winPerUserRuntimePaths {
				if rest[j:] == v {
					return true
				}
			}
		}
	}
	return false
}
