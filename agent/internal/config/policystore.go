package config

import (
	"encoding/json"

	"github.com/edr-platform/agent/internal/statedir"
)

// ★★Why the assigned policy is written to disk.
//
// apply_policy is sent once, when an operator assigns the policy. Measured by
// scanning the repository on 2026-11-23:
//
//	EnqueueApplyPolicy の呼び出し   AgentPolicyHandler.Assign の 1 か所だけ
//	端末がポリシーを引く口          無い
//	Manager.Load()                  ファイルから作り直す（4 か所から呼ばれる）
//
// So the toggles an operator set lasted until the agent next restarted — and
// the updater restarts it on every version it applies (the verify endpoint took
// three in one day on 2026-11-20). The admin screen said "DNS 監視: on" while
// the endpoint collected nothing, and nothing anywhere said so. That is the
// same shape as the four resource limits of orders 28-33: a setting that is
// offered, accepted, and then quietly not in force.
//
// ★What is saved is the POLICY, not the merged config. See PolicyModules for
// why the merged form could not be remembered safely.
//
// ★This does not make the endpoint the source of truth. The server stays
// authoritative: the next apply_policy overwrites this copy. It means only that
// a restart does not silently undo the last thing the operator did. The fuller
// answer — the server re-sending the policy when an agent connects — is
// recorded in section 31-7 and needs a server-side change.

// policyFile is the file name inside the directory chosen by statedir.
const policyFile = "policy.json"

// SavePolicyModules records an applied policy so it survives a restart.
func SavePolicyModules(dataDir string, p PolicyModules) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return statedir.Write(dataDir, policyFile, append(b, '\n'))
}

// LoadPolicyModules reads the last applied policy.
//
// ★A corrupt or empty file reports false, and the caller then leaves the
// config file's values alone. It must never report a zero-valued policy as
// found: that would be {Network:false, DNS:false} — **turning both collectors
// off** because a file could not be parsed. Failing to read is not the same as
// being told "off", and the difference here is a silent sensor.
func LoadPolicyModules(dataDir string) (PolicyModules, bool) {
	b, ok := statedir.Read(dataDir, policyFile)
	if !ok {
		return PolicyModules{}, false
	}
	var p PolicyModules
	if err := json.Unmarshal(b, &p); err != nil {
		return PolicyModules{}, false
	}
	// A policy with no id is not one this agent was ever assigned: policy_id is
	// the discriminator on the wire too (ApplyPolicyCmd rejects payloads
	// without it), so an empty one means the file is not a saved policy.
	if p.PolicyID == "" {
		return PolicyModules{}, false
	}
	return p, true
}
