package detection

import "testing"

func TestSuspiciousServiceImage(t *testing.T) {
	suspicious := []string{
		`C:\Windows\Temp\beacon.exe`,
		`C:\Users\Public\svc.exe`,
		`C:\Windows\System32\cmd.exe /c evil.bat`,
		`powershell.exe -enc SQBFAFgA`,
		`C:\ProgramData\update.ps1`,
		`rundll32.exe C:\a\b.dll,Start`,
		``, // empty ImagePath
		`C:\Users\v\AppData\Local\Temp\x.exe`,
	}
	for _, p := range suspicious {
		if suspiciousServiceImage(p) == "" {
			t.Errorf("expected %q to be flagged suspicious", p)
		}
	}

	benign := []string{
		`C:\Program Files\Contoso\ContosoSvc.exe`,
		`C:\Program Files (x86)\Vendor\agent.exe`,
		`C:\Windows\System32\svchost.exe -k netsvcs`,
	}
	for _, p := range benign {
		if r := suspiciousServiceImage(p); r != "" {
			t.Errorf("expected %q to be benign, flagged: %s", p, r)
		}
	}
}

// Defender's own service must not be reported as a suspicious install.
//
// Defender runs MpDefenderCoreService.exe out of a VERSIONED directory under
// ProgramData, which the writable-directory heuristic matched — and rematched on
// every platform update, because the version number is part of the path so each
// update looks like a new service binary. It produced 6,168 alerts on the live
// fleet from a single legitimate service, the largest false-positive source in
// the queue after the macOS Sigma rule.
//
// The exemption is deliberately narrow: same directory, ATTACKER-CHOSEN
// basename, still suspicious. If it were directory-only it would create a path
// that is writable-looking and never inspected.
func TestSuspiciousServiceImage_DefenderPlatformIsBenign(t *testing.T) {
	const dir = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\`

	benign := []string{
		`"` + dir + `MpDefenderCoreService.exe"`, // the measured false positive
		dir + `MsMpEng.exe`,
		dir + `NisSrv.exe`,
	}
	for _, p := range benign {
		if r := suspiciousServiceImage(p); r != "" {
			t.Errorf("Defender's own service binary %q was flagged (%s). This fires on "+
				"every Defender platform update, on every Windows endpoint.", p, r)
		}
	}

	stillSuspicious := []string{
		dir + `beacon.exe`,                                   // attacker binary in the same directory
		dir + `MpDefenderCoreService.ps1`,                    // script masquerading as Defender
		`"` + dir + `MsMpEng.exe" -enc SQBFAFg`,              // encoded command, Defender basename
		`C:\ProgramData\Microsoft\MpDefenderCoreService.exe`, // right name, wrong directory
	}
	for _, p := range stillSuspicious {
		if suspiciousServiceImage(p) == "" {
			t.Errorf("%q was exempted. The Defender allowance must require BOTH the "+
				"versioned platform directory and a Defender basename, and must not "+
				"override the encoded-command or script checks.", p)
		}
	}
}
