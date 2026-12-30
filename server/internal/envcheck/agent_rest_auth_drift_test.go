package envcheck

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 検証 EC2 の drift-check は、端末向け REST の認証が enforce で効いているかを
// **返答の文言で**測る（scripts/agent-rest-auth-drift.sh）。端末の heartbeat は
// ふだん gRPC で届くので、api のログの件数では測れない（2026-11-22 実測、
// 30 分で REST の heartbeat は 0 件）。
//
// 文言は middleware の AgentRESTAuth が返すもので、スクリプトは同じ文字列を
// 待っている。片方だけ変わると、スクリプトは毎時「判定できません」で鳴る
// （黙って OK にはならない）。その食い違いを PR の時点で捕まえる。

// TestAgentRESTAuthDriftWordingMatchesMiddleware は、スクリプトが待つ 2 つの
// 文言が middleware のコード（注記を除く）に在ることを確かめる。
func TestAgentRESTAuthDriftWordingMatchesMiddleware(t *testing.T) {
	root := repoRoot(t)
	mw, err := srcscan.ReadCode(filepath.Join(root, "server", "internal", "api", "middleware", "agent_token.go"))
	if err != nil {
		t.Fatalf("agent_token.go を読めません: %v", err)
	}
	sh, err := srcscan.ReadCode(filepath.Join(root, "scripts", "agent-rest-auth-drift.sh"))
	if err != nil {
		t.Fatalf("agent-rest-auth-drift.sh を読めません: %v", err)
	}
	for _, w := range []struct{ mode, shVar, text string }{
		{"enforce", "WANT_ENFORCE", "agent token required"},
		{"migrate", "WANT_MIGRATE", "unknown agent"},
	} {
		if !strings.Contains(mw, `"error": "`+w.text+`"`) {
			t.Errorf("middleware が %s のときに返す文言 %q が agent_token.go のコードに見つかりません。"+
				"文言を変えたなら scripts/agent-rest-auth-drift.sh の classify も合わせてください", w.mode, w.text)
		}
		// case の行（`*"$WANT_ENFORCE"*)`）は `*` で始まるので srcscan が注記として
		// 落とす。文言は変数の定義行で突き合わせる。
		if !strings.Contains(sh, w.shVar+`='"`+w.text+`"'`) {
			t.Errorf("scripts/agent-rest-auth-drift.sh が %s の文言 %q を待っていません", w.mode, w.text)
		}
	}
}

// TestAgentRESTAuthDriftIsWiredIntoTheTimer は、検査が 1 時間ごとの drift-check に
// 載っていて、install.sh が写していることを確かめる。片方だけだと、
// 本番では「道具が無い」で毎時落ちるか、そもそも走らない。
func TestAgentRESTAuthDriftIsWiredIntoTheTimer(t *testing.T) {
	root := repoRoot(t)
	drift, err := srcscan.ReadCode(filepath.Join(root, "scripts", "drift-textfile.sh"))
	if err != nil {
		t.Fatalf("drift-textfile.sh を読めません: %v", err)
	}
	if !strings.Contains(drift, `agentauth) tool="$here/agent-rest-auth-drift.sh"`) {
		t.Errorf("drift-textfile.sh が agent-rest-auth-drift.sh を agentauth の検査として呼んでいません")
	}
	install, err := srcscan.ReadCode(filepath.Join(root, "deploy", "drift-check", "install.sh"))
	if err != nil {
		t.Fatalf("install.sh を読めません: %v", err)
	}
	if !strings.Contains(install, "agent-rest-auth-drift.sh") {
		t.Errorf("deploy/drift-check/install.sh が agent-rest-auth-drift.sh を /usr/local/lib/edr へ写していません")
	}
}

// TestAgentRESTAuthDriftClassification は判定そのものを PR の CI で走らせる。
// scripts/*_test.sh を回す経路は heartbeat.yml（定期実行）しかなく、PR では走らない。
func TestAgentRESTAuthDriftClassification(t *testing.T) {
	root := repoRoot(t)
	bash, err := exec.LookPath("bash")
	if err != nil {
		// ★黙って skip しないこと。Linux（CI）で bash が無いのは異常。
		if runtime.GOOS == "windows" {
			t.Skipf("bash が見つかりません（Windows）。CI の Linux では走ります: %v", err)
		}
		t.Fatalf("bash が見つかりません: %v", err)
	}
	script := filepath.Join(root, "scripts", "agent_rest_auth_drift_test.sh")
	out, err := exec.Command(bash, script).CombinedOutput() //nolint:gosec // fixed repo-relative path
	if err != nil {
		t.Errorf("agent REST 認証の判定の試験が落ちました: %v\n%s", err, out)
	}
}
