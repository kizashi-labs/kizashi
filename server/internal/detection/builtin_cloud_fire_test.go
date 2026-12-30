package detection

import (
	"strings"
	"testing"
)

// TestCloudAttackRulesFire verifies the cloud-attack builtin rules (IMDS credential
// theft, cloud CLI discovery, Kubernetes SA-token theft) fire on representative
// telemetry through the real flatten+alias+evaluate path, and that near-miss benign
// commands do not. These close a genuine gap: the pre-existing set had container
// escape but no cloud-credential / cloud-recon coverage (T1552.005 / T1526 / T1552.007).
func TestCloudAttackRulesFire(t *testing.T) {
	ev := NewSigmaEvaluator()
	LoadBuiltinRules(ev)

	fires := func(title string, event map[string]interface{}) bool {
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == title {
				return true
			}
		}
		return false
	}

	proc := func(image, cmd string) map[string]interface{} {
		return map[string]interface{}{"type": "process", "image_path": image, "command_line": cmd}
	}

	// ── Positive cases ────────────────────────────────────────────────────
	pos := []struct {
		title, image, cmd string
	}{
		{
			"Cloud Instance Metadata Service (IMDS) Credential Access",
			"/usr/bin/curl",
			"curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/web-role",
		},
		{
			// GCP metadata hostname + computeMetadata path.
			"Cloud Instance Metadata Service (IMDS) Credential Access",
			"/usr/bin/curl",
			`curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token`,
		},
		{
			"Cloud Service Discovery or Secret Enumeration via CLI",
			"/usr/local/bin/aws",
			"aws sts get-caller-identity",
		},
		{
			"Cloud Service Discovery or Secret Enumeration via CLI",
			"/usr/local/bin/aws",
			"aws secretsmanager get-secret-value --secret-id prod/db",
		},
		{
			"Kubernetes Service Account Token Access",
			"/bin/cat",
			"cat /var/run/secrets/kubernetes.io/serviceaccount/token",
		},
		{
			// ★これは**残っている誤検知**を固定するための項目で、望ましい
			// 挙動ではない。AWS SSM Patch Manager (AWS-RunPatchBaseline) は
			// 毎回この形の curl でインスタンスロールを取る。実測 (2026-09-08):
			//
			//	ssm-document-wo → sh -c .../PatchLinux/_script.sh
			//	  → python3 -u ./main_entrance_cross_account.py
			//	    → sh -c curl -H "X-aws-ec2-metadata-token: ..." 			//	                 .../latest/meta-data/iam/security-credentials
			//
			// **深さ 1 の親では区別できない**（curl の親は sh、その親が
			// python3、SSM が見えるのは 3 段上）。イベントは
			// parent_image / parent_name しか運ばないので、ルールでは
			// 落とせない。祖先の系統をイベントに載せるまでは 1 日 1 件鳴る。
			"Cloud Instance Metadata Service (IMDS) Credential Access",
			"/usr/bin/curl",
			`curl -H "X-aws-ec2-metadata-token: AQAEAI" -m 10 -f -s http://169.254.169.254/latest/meta-data/iam/security-credentials`,
		},
	}
	for _, tc := range pos {
		if !fires(tc.title, proc(tc.image, tc.cmd)) {
			t.Errorf("rule %q did not fire on: %s", tc.title, tc.cmd)
		}
	}

	// ── Negative cases (near-miss benign) ─────────────────────────────────
	neg := []struct {
		title, image, cmd string
	}{
		{
			// Reaching IMDS IP but without a credential/metadata intent path.
			"Cloud Instance Metadata Service (IMDS) Credential Access",
			"/usr/bin/ping",
			"ping -c1 169.254.169.254",
		},
		{
			// Benign aws usage that is not caller-identity / enumeration.
			"Cloud Service Discovery or Secret Enumeration via CLI",
			"/usr/local/bin/aws",
			"aws s3 cp file.txt s3://bucket/",
		},
		{
			// Reading an unrelated file, not the SA token path.
			"Kubernetes Service Account Token Access",
			"/bin/cat",
			"cat /etc/hostname",
		},
		// ── 「アドレスを口にしただけ」で鳴らないこと ──────────────
		//
		// この規則には元々ツールの条件が無く、**コマンドラインに
		// 169.254.169.254 と meta-data の文字列が入っているだけで**鳴った。
		// つまり **IMDS のアラートを調べる作業そのものが新しいアラートを作る。**
		// 2026-09-08 に検証環境で実測した（この 3 件はその実物の形）:
		//
		//	08:15  psql -c "... command_line LIKE '%169.254.169.254%' ..."   → sev7
		//	08:24  同じ調査クエリ                                            → sev7
		//	08:25  find ... -name main_entrance_cross_account.py             （追跡中の実行）
		//
		// 起点を絞るのは検知力を落とさない。攻撃側が IMDS を叩くときも
		// **URL がコマンドラインに乗るのは取得ツールを起動した場合**で、
		// そのツールは下の許可一覧に入っている。
		{
			"Cloud Instance Metadata Service (IMDS) Credential Access",
			"/usr/bin/psql",
			`psql -c "SELECT * FROM events WHERE command_line LIKE '%169.254.169.254%' AND cmd LIKE '%meta-data%'"`,
		},
		{
			"Cloud Instance Metadata Service (IMDS) Credential Access",
			"/usr/bin/grep",
			"grep -rn 169.254.169.254/latest/meta-data/iam/security-credentials /var/log",
		},
		{
			// シェル自身は取得ツールではない。子プロセスの curl 側で鳴る。
			"Cloud Instance Metadata Service (IMDS) Credential Access",
			"/bin/sh",
			`/bin/sh -c curl -m 10 -f -s http://169.254.169.254/latest/meta-data/iam/security-credentials`,
		},
	}
	for _, tc := range neg {
		if fires(tc.title, proc(tc.image, tc.cmd)) {
			t.Errorf("rule %q should NOT fire on benign: %s", tc.title, tc.cmd)
		}
	}

	// ── 系統による除外 ────────────────────────────────────────────────────
	//
	// **深さ 1 の親では区別できない誤検知**。AWS SSM Patch Manager は毎回
	// この形でインスタンスロールを取る。curl の親は sh、その親が python3 で、
	// SSM が見えるのは 3 段上 —— ParentImage には出てこない。
	//
	//	ssm-document-wo → sh -c .../PatchLinux/_script.sh
	//	  → python3 -u ./main_entrance_cross_account.py
	//	    → sh -c curl .../iam/security-credentials → curl
	const ssmScript = "/var/lib/amazon/ssm/i-0582/document/orchestration/247a/PatchLinux/_script.sh"
	imdsCmd := `curl -H "X-aws-ec2-metadata-token: AQAEAI" -m 10 -f -s http://169.254.169.254/latest/meta-data/iam/security-credentials`

	withAncestry := func(image, cmd string, ancestry []string) map[string]interface{} {
		e := proc(image, cmd)
		e["ancestry"] = strings.Join(ancestry, " ")
		e["ancestor_images"] = ancestry
		return e
	}

	for _, title := range []string{
		"Cloud Instance Metadata Service (IMDS) Credential Access",
		"Cloud Instance Metadata Service Access",
	} {
		// 系統に SSM が居れば鳴らない。
		if fires(title, withAncestry("/usr/bin/curl", imdsCmd,
			[]string{"/bin/sh", "/usr/bin/python3", ssmScript, "/usr/bin/ssm-document-worker"})) {
			t.Errorf("rule %q: SSM の系統でも鳴っています。除外が効いていません", title)
		}
		// cloud-init も同じ扱い。
		if fires(title, withAncestry("/usr/bin/curl", imdsCmd,
			[]string{"/bin/sh", "/var/lib/cloud/instance/scripts/part-001"})) {
			t.Errorf("rule %q: cloud-init の系統でも鳴っています", title)
		}
		// **系統が無関係なら鳴る**。除外が広すぎて検知を殺していないこと。
		if !fires(title, withAncestry("/usr/bin/curl", imdsCmd,
			[]string{"/bin/bash", "/usr/sbin/nginx"})) {
			t.Errorf("rule %q: 無関係な系統で鳴らなくなりました。除外が広すぎます", title)
		}
		// 系統が取れていない古いエージェントでも鳴る (除外は「在るときだけ」効く)。
		if !fires(title, proc("/usr/bin/curl", imdsCmd)) {
			t.Errorf("rule %q: 系統の無いイベントで鳴らなくなりました。"+
				"古いエージェントからのイベントが素通りします", title)
		}
	}
}
