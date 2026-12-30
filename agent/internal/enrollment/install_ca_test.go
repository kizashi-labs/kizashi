package enrollment

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runInstallShFunc sources deploy/install/install.sh without running main,
// replaces the download with a copy of served (what the server would return),
// and runs script. It returns the combined output and the exit code.
func runInstallShFunc(t *testing.T, served string, env []string, script string) (string, int) {
	t.Helper()
	src := readRepoFile(t, "deploy/install/install.sh")
	src = strings.Replace(src, "\nmain \"$@\"\n", "\n", 1)
	lib := filepath.Join(t.TempDir(), "install-lib.sh")
	if err := os.WriteFile(lib, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	full := `source "` + lib + `"
http_get() { cp "$SERVED_CA" "$2"; }
` + script
	cmd := exec.Command("bash", "-c", full)
	cmd.Env = append(os.Environ(), append(env, "SERVED_CA="+served)...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

// install.sh with EDR_INGESTION_TLS=1 downloaded the platform CA from
// SERVER_URL and trusted it on the strength of the HTTPS connection alone
// (none at all with SKIP_VERIFY=1). A downloaded CA now has to match
// EDR_CA_FINGERPRINT, taken from the server out of band.
func TestInstallSh_ChecksTheCAFingerprint(t *testing.T) {
	requireScriptTools(t)
	ca := newPlatformCA(t)
	served := filepath.Join(t.TempDir(), "served.pem")
	if err := os.WriteFile(served, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"SERVER_URL=https://edr.example.com", "ENROLLMENT_TOKEN=tok", "EDR_INGESTION_TLS=1"}

	// Refused before anything is installed when the fingerprint is missing.
	out, code := runInstallShFunc(t, served, base, `check_env; echo PASSED`)
	if code == 0 || strings.Contains(out, "PASSED") || !strings.Contains(out, "EDR_CA_FINGERPRINT") {
		t.Fatalf("no fingerprint: exit %d\n%s", code, out)
	}
	// Malformed.
	if out, code := runInstallShFunc(t, served, append(base, "EDR_CA_FINGERPRINT=abc"), `check_env`); code == 0 {
		t.Fatalf("malformed fingerprint accepted\n%s", out)
	}
	// A CA file given instead: no fingerprint needed.
	if out, code := runInstallShFunc(t, served, append(base, "EDR_CA_CERT_PATH="+served), `check_env`); code != 0 {
		t.Fatalf("EDR_CA_CERT_PATH without a fingerprint: exit %d\n%s", code, out)
	}

	run := func(fp string, extra ...string) (string, int, string) {
		dir := t.TempDir()
		caFile := filepath.Join(dir, "ca.crt")
		env := append(append(append([]string{}, base...), extra...), "EDR_CA_FINGERPRINT="+fp)
		out, code := runInstallShFunc(t, served, env,
			`CA_CERT_FILE="`+caFile+`"; check_env; install_platform_ca; echo "WRITTEN=$CA_CERT_WRITTEN"`)
		return out, code, caFile
	}

	// A different CA's fingerprint: nothing left behind for the agent to trust.
	out, code, caFile := run(caFingerprint(newPlatformCA(t), true))
	if code == 0 || !strings.Contains(out, "fingerprint") {
		t.Fatalf("wrong fingerprint: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(caFile); !os.IsNotExist(err) {
		t.Error("ca.crt left in place after a fingerprint mismatch")
	}
	// Also for a CA file passed in, when a fingerprint is given.
	if out, code, _ := run(caFingerprint(newPlatformCA(t), false), "EDR_CA_CERT_PATH="+served); code == 0 {
		t.Fatalf("EDR_CA_CERT_PATH with a wrong fingerprint accepted\n%s", out)
	}

	// The right one, in either form.
	for _, fp := range []string{caFingerprint(ca, true), strings.ToLower(caFingerprint(ca, false))} {
		out, code, caFile := run(fp)
		if code != 0 || !strings.Contains(out, "WRITTEN="+caFile) {
			t.Fatalf("matching fingerprint %s: exit %d\n%s", fp, code, out)
		}
		if b, _ := os.ReadFile(caFile); string(b) != string(ca.pem) {
			t.Error("ca.crt is not the served CA")
		}
	}
}

// install.ps1: the same rule, run under pwsh when it is installed (the Linux
// CI runners have it). The early refusal happens before anything is installed,
// so running the script itself is safe.
func TestInstallPs1_RequiresTheCAFingerprint(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not available")
	}
	script := filepath.Join("..", "..", "..", "deploy", "install", "install.ps1")
	run := func(args ...string) (string, int) {
		cmd := exec.Command(pwsh, append([]string{"-NoProfile", "-NonInteractive", "-File", script,
			"-ServerUrl", "https://edr.example.com", "-EnrollmentToken", "tok", "-IngestionTls"}, args...)...)
		cmd.Env = os.Environ()
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return string(out), code
	}
	if out, code := run(); code != 1 || !strings.Contains(out, "-CaFingerprint") {
		t.Fatalf("no fingerprint: exit %d\n%s", code, out)
	}
	if out, code := run("-CaFingerprint", "abc"); code != 1 || !strings.Contains(out, "64 hex digits") {
		t.Fatalf("malformed fingerprint: exit %d\n%s", code, out)
	}
}

// Debt P1-13: the installers enroll over mTLS unless plaintext is written out.
// Before, leaving EDR_INGESTION_TLS unset installed a plaintext agent.
func TestInstallSh_DefaultsToMTLS_PlaintextOnlyWhenExplicit(t *testing.T) {
	requireScriptTools(t)
	ca := newPlatformCA(t)
	served := filepath.Join(t.TempDir(), "served.pem")
	if err := os.WriteFile(served, ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"SERVER_URL=https://edr.example.com", "ENROLLMENT_TOKEN=tok", "EDR_INGESTION_TLS="}

	// Unset: mTLS, so the CA fingerprint is required before anything is installed.
	out, code := runInstallShFunc(t, served, base, `check_env; echo PASSED`)
	if code == 0 || strings.Contains(out, "PASSED") || !strings.Contains(out, "EDR_CA_FINGERPRINT") ||
		!strings.Contains(out, "EDR_INGESTION_TLS=0") {
		t.Fatalf("unset must mean mTLS and point at the plaintext opt-out: exit %d\n%s", code, out)
	}
	// Unset with the right fingerprint: the CA is placed and ca_cert gets written.
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	out, code = runInstallShFunc(t, served, append(base, "EDR_CA_FINGERPRINT="+caFingerprint(ca, true)),
		`CA_CERT_FILE="`+caFile+`"; check_env; install_platform_ca; echo "WRITTEN=$CA_CERT_WRITTEN"`)
	if code != 0 || !strings.Contains(out, "WRITTEN="+caFile) {
		t.Fatalf("unset + fingerprint: exit %d\n%s", code, out)
	}

	// Plaintext only when written: no CA, a warning, and nothing refused.
	out, code = runInstallShFunc(t, served, append(base[:2:2], "EDR_INGESTION_TLS=0"),
		`CA_CERT_FILE="`+filepath.Join(t.TempDir(), "ca.crt")+`"; check_env; install_platform_ca; echo "WRITTEN=[$CA_CERT_WRITTEN]"`)
	if code != 0 || !strings.Contains(out, "WRITTEN=[]") || !strings.Contains(out, "9091") {
		t.Fatalf("EDR_INGESTION_TLS=0: exit %d\n%s", code, out)
	}

	// Contradictions and typos stop before anything is installed.
	for _, env := range [][]string{
		{"EDR_INGESTION_TLS=0", "EDR_CA_CERT_PATH=" + served},
		{"EDR_INGESTION_TLS=2"},
		{"EDR_INGESTION_TLS=false"},
	} {
		if out, code := runInstallShFunc(t, served, append(base[:2:2], env...), `check_env; echo PASSED`); code == 0 || strings.Contains(out, "PASSED") {
			t.Errorf("%v accepted\n%s", env, out)
		}
	}
}

func TestInstallPs1_DefaultsToMTLS_PlaintextOnlyWhenExplicit(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not available")
	}
	script := filepath.Join("..", "..", "..", "deploy", "install", "install.ps1")
	run := func(env []string, args ...string) (string, int) {
		cmd := exec.Command(pwsh, append([]string{"-NoProfile", "-NonInteractive", "-File", script,
			"-ServerUrl", "https://edr.example.com", "-EnrollmentToken", "tok"}, args...)...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return string(out), code
	}
	// No switch: mTLS, refused for want of the fingerprint, pointing at -Plaintext.
	if out, code := run([]string{"EDR_INGESTION_TLS="}); code != 1 || !strings.Contains(out, "-CaFingerprint") || !strings.Contains(out, "-Plaintext") {
		t.Fatalf("default: exit %d\n%s", code, out)
	}
	for _, tc := range []struct {
		env  []string
		args []string
	}{
		{nil, []string{"-Plaintext", "-IngestionTls"}},
		{nil, []string{"-Plaintext", "-CaCertPath", "ca.crt"}},
		{[]string{"EDR_INGESTION_TLS=0"}, []string{"-CaCertPath", "ca.crt"}},
		{[]string{"EDR_INGESTION_TLS=2"}, nil},
	} {
		if out, code := run(tc.env, tc.args...); code != 1 || !strings.Contains(out, "[ERROR]") {
			t.Errorf("%v %v: exit %d\n%s", tc.env, tc.args, code, out)
		}
	}
}

// Rerunning the old command on an installed plaintext endpoint now stops at
// the fingerprint check (mTLS by default). That refusal must not take the
// installed service down with it: the EXIT trap used to stop and delete
// edr-watchdog.service on any failure, including prerequisite checks.
func TestInstallSh_RefusalBeforeInstallKeepsTheExistingService(t *testing.T) {
	requireScriptTools(t)
	served := filepath.Join(t.TempDir(), "served.pem")
	if err := os.WriteFile(served, newPlatformCA(t).pem, 0o600); err != nil {
		t.Fatal(err)
	}
	units := t.TempDir()
	unit := filepath.Join(units, "edr-watchdog.service")
	if err := os.WriteFile(unit, []byte("[Unit]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(t.TempDir(), "calls")
	script := `SYSTEMD_UNIT_DIR="` + units + `"
systemctl() { echo "systemctl $*" >> "` + calls + `"; }
check_env; echo PASSED`
	out, code := runInstallShFunc(t, served,
		[]string{"SERVER_URL=https://edr.example.com", "ENROLLMENT_TOKEN=tok", "EDR_INGESTION_TLS="}, script)
	if code == 0 || strings.Contains(out, "PASSED") {
		t.Fatalf("expected the fingerprint refusal: exit %d\n%s", code, out)
	}
	if _, err := os.Stat(unit); err != nil {
		t.Errorf("existing service unit removed by a prerequisite refusal: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(calls); err == nil {
		t.Errorf("systemctl called on a prerequisite refusal: %s", b)
	}

	// From the service step on, a failure still removes the half-installed unit.
	out, _ = runInstallShFunc(t, served, nil, `SYSTEMD_UNIT_DIR="`+units+`"
systemctl() { :; }
SERVICE_STEP_STARTED=1; false`)
	if _, err := os.Stat(unit); !os.IsNotExist(err) {
		t.Errorf("a failure during the service step should remove the unit\n%s", out)
	}
}
