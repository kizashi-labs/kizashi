package detection

import (
	"encoding/json"
	"testing"
)

// Sigma's `Field: null` means "the field is absent". The evaluator used to
// refuse the check when the field was absent and to match any present value,
// which inverted every SigmaHQ `filter_*_null` (debt ledger P4-38).
// These tests pin the Sigma meaning.

func nullRuleMatches(t *testing.T, yaml string, event map[string]interface{}) bool {
	t.Helper()
	e := NewSigmaEvaluator()
	if err := e.LoadRule(yaml); err != nil {
		t.Fatalf("LoadRule: %v", err)
	}
	// Every probe rule is process_creation. The category gate is on by
	// default (P4-9), so an event without its envelope `type` is dropped
	// before the fields are looked at; give it the type production events carry.
	if _, ok := event["type"]; !ok {
		event["type"] = "process"
	}
	return len(e.EvaluateEvent(event)) > 0
}

const nullSelectionRule = `
title: null selection probe
id: 00000000-0000-0000-0000-00000000a001
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    CurrentDirectory: null
  condition: selection
level: low
`

func TestSigmaNullMatchesAbsentField(t *testing.T) {
	ev := map[string]interface{}{"Image": `C:\Windows\System32\rundll32.exe`}
	if !nullRuleMatches(t, nullSelectionRule, ev) {
		t.Fatal("`CurrentDirectory: null` must match an event without CurrentDirectory")
	}
}

func TestSigmaNullMatchesNilValue(t *testing.T) {
	ev := map[string]interface{}{"Image": `C:\Windows\System32\rundll32.exe`, "CurrentDirectory": nil}
	if !nullRuleMatches(t, nullSelectionRule, ev) {
		t.Fatal("`CurrentDirectory: null` must match a nil CurrentDirectory")
	}
}

func TestSigmaNullDoesNotMatchPresentValue(t *testing.T) {
	// Old behaviour: null was stringified to "" and compared as a substring,
	// so every present value matched.
	ev := map[string]interface{}{"Image": `C:\Windows\System32\rundll32.exe`, "CurrentDirectory": `D:\`}
	if nullRuleMatches(t, nullSelectionRule, ev) {
		t.Fatal("`CurrentDirectory: null` must not match a present CurrentDirectory")
	}
}

func TestSigmaNullInValueList(t *testing.T) {
	rule := `
title: null in list probe
id: 00000000-0000-0000-0000-00000000a002
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    CurrentDirectory|startswith:
      - null
      - 'D:\'
  condition: selection
level: low
`
	base := `C:\Windows\System32\rundll32.exe`
	cases := []struct {
		name string
		ev   map[string]interface{}
		want bool
	}{
		{"absent", map[string]interface{}{"Image": base}, true},
		{"listed value", map[string]interface{}{"Image": base, "CurrentDirectory": `D:\iso\`}, true},
		{"other value", map[string]interface{}{"Image": base, "CurrentDirectory": `C:\Users\a\`}, false},
	}
	for _, c := range cases {
		if got := nullRuleMatches(t, rule, c.ev); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// lolbinAbnormalDriveRule is the SigmaHQ rule as stored in the verify EC2's
// `rules` table (source=sigmahq, id d4ca7c59-…, read 2026-12-06), trimmed to
// the parts the evaluator reads.
const lolbinAbnormalDriveRule = `
title: LOLBIN Execution From Abnormal Drive
id: d4ca7c59-e9e4-42d8-bf57-91a776efcb87
status: test
tags:
    - attack.stealth
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        - Image|endswith:
              - '\calc.exe'
              - '\certutil.exe'
              - '\cmstp.exe'
              - '\cscript.exe'
              - '\installutil.exe'
              - '\mshta.exe'
              - '\regsvr32.exe'
              - '\rundll32.exe'
              - '\wscript.exe'
        - OriginalFileName:
              - 'CALC.EXE'
              - 'CertUtil.exe'
              - 'CMSTP.EXE'
              - 'cscript.exe'
              - 'installutil.exe'
              - 'MSHTA.EXE'
              - 'REGSVR32.EXE'
              - 'RUNDLL32.EXE'
              - 'wscript.exe'
    filter_main_currentdirectory:
        CurrentDirectory|contains: 'C:\'
    filter_main_empty:
        CurrentDirectory: ''
    filter_main_null:
        CurrentDirectory: null
    condition: selection and not 1 of filter_main_*
level: medium
`

// realRundll32ProcessEvent is events.raw_data of event 7e2b6ef4-… on the verify
// EC2 (ENDPOINT-02, 2026-12-06 03:02Z), one of the 176 events this rule alerted on
// in 30 days. Copied verbatim: no CurrentDirectory, as on every Windows process
// event (the agent does not collect it).
const realRundll32ProcessEvent = `{"md5": "4a3c72ebd1f63b81fc8c96b1d563a083", "pid": 960, "ppid": 1636, "sha1": "c74b63c02a042689b4b3368f75ae8661099ba58c", "action": "create", "sha256": "d2567424ddc7e03710c99d4ccd7c8d4ab36e12c83b79dc0d310b1426393927f3", "ancestry": "C:\\Windows\\System32\\svchost.exe C:\\Windows\\System32\\services.exe C:\\Windows\\System32\\wininit.exe", "username": "NT AUTHORITY\\SYSTEM", "image_path": "C:\\Windows\\system32\\rundll32.exe", "parent_name": "svchost.exe", "command_line": "\"C:\\Windows\\system32\\rundll32.exe\" C:\\Windows\\system32\\PcaSvc.dll,PcaPatchSdbTask", "company_name": "Microsoft Corporation", "parent_image": "C:\\Windows\\System32\\svchost.exe", "process_name": "rundll32.exe", "product_name": "Microsoft® Windows® Operating System", "ancestor_images": ["C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\System32\\services.exe", "C:\\Windows\\System32\\wininit.exe"], "file_description": "Windows host process (Rundll32)", "original_file_name": "RUNDLL32.EXE.MUI"}`

func realLolbinEvent(t *testing.T) map[string]interface{} {
	t.Helper()
	var ev map[string]interface{}
	if err := json.Unmarshal([]byte(realRundll32ProcessEvent), &ev); err != nil {
		t.Fatal(err)
	}
	ev["type"] = "process"
	addPipelineSigmaAliases(ev)
	return ev
}

func TestLolbinAbnormalDriveSilentOnRealSystemRundll32(t *testing.T) {
	// Evaluate several times: the alias pass once flapped with map order
	// (feedback: test fixtures must copy the real event).
	for i := 0; i < 20; i++ {
		if nullRuleMatches(t, lolbinAbnormalDriveRule, realLolbinEvent(t)) {
			t.Fatal("svchost-launched C:\\Windows\\system32\\rundll32.exe with no CurrentDirectory must not alert")
		}
	}
}

func TestLolbinAbnormalDriveStillFiresWithAbnormalDrive(t *testing.T) {
	// The rule's intent survives: given a working directory on a mounted ISO,
	// it fires. (The agent does not collect CurrentDirectory yet, so in
	// production the rule is now silent rather than firing on every LOLBIN.)
	ev := realLolbinEvent(t)
	ev["CurrentDirectory"] = `E:\`
	if !nullRuleMatches(t, lolbinAbnormalDriveRule, ev) {
		t.Fatal("rundll32 with CurrentDirectory E:\\ must alert")
	}
	ev["CurrentDirectory"] = `C:\Users\alice\`
	if nullRuleMatches(t, lolbinAbnormalDriveRule, ev) {
		t.Fatal("rundll32 with CurrentDirectory on C: must not alert")
	}
}

// agent が作業ディレクトリを送るようになった後の形（ingestion が出す欄名
// current_directory のまま届き、別名で CurrentDirectory になる）。別名が無いと、
// 値があっても欄が無い扱いになりルールは永久に鳴らない。
func TestLolbinAbnormalDriveFiresFromAgentNativeField(t *testing.T) {
	cases := []struct {
		dir  string
		want bool
	}{
		{`E:\`, true},                   // ISO を開いた別ドライブ
		{`D:\payload\`, true},           // 別ドライブの下
		{`C:\Windows\system32\`, false}, // 普段の rundll32
		{`C:\Users\alice\Downloads\`, false},
	}
	for _, c := range cases {
		var ev map[string]interface{}
		if err := json.Unmarshal([]byte(realRundll32ProcessEvent), &ev); err != nil {
			t.Fatal(err)
		}
		ev["type"] = "process"
		ev["current_directory"] = c.dir
		addPipelineSigmaAliases(ev)
		if got := nullRuleMatches(t, lolbinAbnormalDriveRule, ev); got != c.want {
			t.Errorf("current_directory=%q: fired=%v, want %v", c.dir, got, c.want)
		}
	}
}
