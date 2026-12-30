package detection

import "testing"

// DB Sigma rules must stay OS-scoped after moving to this engine.
//
// server-detect gated them on the `rules.platform` column — that is what kept a
// macOS-only rule off Linux telemetry. This pipeline never had any platform
// scoping of its own, so when SetDBSigmaEvaluation handed the rules over, the
// gate would have been lost with the engine that applied it.
//
// Scope, stated honestly: a soak on a benign Linux/Windows fleet measured NO
// change from this DB-rule gate (271 detection rows either way). The gate
// restores a property the ownership move removed; for DB rules it is not a
// false-positive reduction, and this test is the only evidence that it works,
// because the fleet never exercised it.
//
// The 8 macOS-rule firings that first drew attention to OS scoping came from a
// BUILTIN — "macOS Ingress Tool Transfer via curl/osascript" — not from a DB
// rule. Builtins carry no platform column, so they were left ungated and that
// rule kept firing: 7,017 alerts on a Linux host over 30 days, 75% of all
// builtin Sigma alerts, on a fleet with no macOS agent. Builtins are now gated
// on logsource.product too (TestBuiltinPlatformGate below).
//
// Still deliberately NOT enforced: logsource.CATEGORY, which stays in shadow
// mode. That is P4-9 and a much wider question — do not read this file as
// having settled it.
//
// The gate itself is rules.PlatformMatchesEvent, reused rather than
// reimplemented so both engines stay on one set of contract tests.
func TestDBRulePlatformGateInAPIEvaluator(t *testing.T) {
	const macRule = `
title: macOS-only tool transfer
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'curl '
  condition: selection`

	fires := func(ev *SigmaEvaluator, platform string) bool {
		event := map[string]interface{}{
			"type":         "process",
			"platform":     platform,
			"image_path":   "/usr/bin/curl",
			"command_line": "curl https://example.com/x -o /tmp/x",
		}
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == "macOS-only tool transfer" {
				return true
			}
		}
		return false
	}

	t.Run("macOS rule does not fire on Linux telemetry", func(t *testing.T) {
		ev := NewSigmaEvaluator()
		if err := ev.loadDBRule(macRule, nil, 5, []string{"macos"}, ""); err != nil {
			t.Fatalf("load: %v", err)
		}
		if fires(ev, "linux") {
			t.Error("a macOS-scoped DB rule matched a Linux event. The platform column is " +
				"either not being carried into this evaluator or not being checked — the OS " +
				"scoping that server-detect applied to these rules has been lost with the move.")
		}
	})

	t.Run("and still fires on its own platform", func(t *testing.T) {
		ev := NewSigmaEvaluator()
		if err := ev.loadDBRule(macRule, nil, 5, []string{"macos"}, ""); err != nil {
			t.Fatalf("load: %v", err)
		}
		if !fires(ev, "macos") {
			t.Error("the rule stopped firing on macOS too — the gate is suppressing the " +
				"detection it was supposed to scope, not scope it")
		}
		// darwin≡macos is pinned by rules.TestPlatformMatchesEvent; assert the api
		// side inherits it rather than growing its own spelling table.
		if !fires(ev, "darwin") {
			t.Error(`platform "darwin" was gated out of a macos rule — the api path is not ` +
				"using rules.PlatformMatchesEvent's canonical spellings")
		}
	})

	t.Run("unknown event OS fails open", func(t *testing.T) {
		ev := NewSigmaEvaluator()
		if err := ev.loadDBRule(macRule, nil, 5, []string{"macos"}, ""); err != nil {
			t.Fatalf("load: %v", err)
		}
		if !fires(ev, "") {
			t.Error("an event with no platform was gated out. The gate must fail OPEN: a " +
				"missing label is a telemetry gap, and silently dropping detections for it " +
				"is indistinguishable from having no rules at all (see P5-24).")
		}
	})

	t.Run("a builtin that declares no product is never gated", func(t *testing.T) {
		ev := NewSigmaEvaluator()
		if err := ev.LoadRule(macRule); err != nil {
			t.Fatalf("load: %v", err)
		}
		if !fires(ev, "linux") {
			t.Error("a builtin with no logsource.product was platform-gated. An absent " +
				"product must fail open; gating on it would silence most of the builtin " +
				"corpus, which declares no product at all.")
		}
	})
}

// Builtins are gated on logsource.product.
//
// The rule this exists for is "macOS Ingress Tool Transfer via curl/osascript"
// (logsource.product: macos), whose `curl ... -o` selection matches routine
// Linux downloads. On the live fleet it produced 7,017 alerts on ONE Linux host
// in 30 days — 75% of every builtin Sigma alert, on a fleet with no macOS agent
// — and it buried a real 24h RDP brute force in the same queue.
//
// This drives the REAL builtin corpus, not a fixture: the bug was a property of
// the shipped rules, and a fixture would have passed all along.
func TestBuiltinPlatformGate(t *testing.T) {
	ev := NewSigmaEvaluator()
	if n := LoadBuiltinRules(ev); n == 0 {
		t.Fatal("no builtin rules loaded")
	}

	firesOn := func(title, platform string, event map[string]interface{}) bool {
		event["platform"] = platform
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == title {
				return true
			}
		}
		return false
	}
	curlDownload := func() map[string]interface{} {
		return map[string]interface{}{
			"type":         "process",
			"image_path":   "/usr/bin/curl",
			"command_line": "curl https://example.com/pkg.tar.gz -o /tmp/pkg.tar.gz",
		}
	}

	const macRule = "macOS Ingress Tool Transfer via curl/osascript"

	t.Run("macOS builtin does not fire on Linux telemetry", func(t *testing.T) {
		if firesOn(macRule, "linux", curlDownload()) {
			t.Errorf("%q matched a Linux event. Its logsource.product is macos and the "+
				"fleet has no macOS agent, so every one of these is a false positive.", macRule)
		}
	})

	t.Run("and still fires on macOS", func(t *testing.T) {
		if !firesOn(macRule, "macos", curlDownload()) {
			t.Errorf("%q stopped firing on macOS. The gate is meant to scope the rule, "+
				"not delete it.", macRule)
		}
	})

	t.Run("unknown event OS fails open", func(t *testing.T) {
		if !firesOn(macRule, "", curlDownload()) {
			t.Errorf("%q was gated out of an event with no platform label. A missing "+
				"label is a telemetry gap, and dropping detections for it is "+
				"indistinguishable from having no rules at all.", macRule)
		}
	})
}

// Cross-platform builtins must not carry a single-OS logsource.product.
//
// This is the failure mode that made the gate above dangerous enough to audit
// every builtin first: when a rule's CONTENT covers two OSes but its LABEL names
// one, the gate does not fire an alert or log a warning — the detection simply
// stops, and nothing reports it. All 269 product-labelled builtins were checked
// for that contradiction; these 5 had it and were unlabelled.
//
// Each of the paths below is matched by the rule's own detection block, so if
// someone re-adds a `product:` to one of them this fails instead of quietly
// costing the platform a detection.
func TestCrossPlatformBuiltinsAreNotOSLabelled(t *testing.T) {
	ev := NewSigmaEvaluator()
	if n := LoadBuiltinRules(ev); n == 0 {
		t.Fatal("no builtin rules loaded")
	}

	cases := []struct {
		title    string
		platform string
		event    map[string]interface{}
	}{
		{"Tor Anonymity Client Execution", "linux", map[string]interface{}{
			"type": "process", "image_path": "/usr/bin/tor", "command_line": "tor -f /etc/tor/torrc"}},
		{"Private Key Harvesting", "linux", map[string]interface{}{
			"type": "process", "image_path": "/usr/bin/find",
			"command_line": "find / -name id_rsa 2>/dev/null"}},
		{"Compile After Delivery", "windows", map[string]interface{}{
			"type": "process", "image_path": `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`,
			"command_line": `csc.exe /out:C:\Windows\Temp\p.exe C:\Windows\Temp\p.cs`}},
		{"Suspicious Python One-Liner Execution", "windows", map[string]interface{}{
			"type": "process", "image_path": `C:\Python311\python.exe`,
			"command_line": `python.exe -c "import socket;s=socket.socket();s.connect(('10.0.0.9',443))"`}},
		{"Web Server Process Spawning a Shell", "windows", map[string]interface{}{
			"type": "process", "parent_image": `C:\Windows\System32\inetsrv\w3wp.exe`,
			"image_path": `C:\Windows\System32\cmd.exe`, "command_line": `cmd.exe /c whoami`}},
	}

	for _, tc := range cases {
		t.Run(tc.title, func(t *testing.T) {
			tc.event["platform"] = tc.platform
			addPipelineSigmaAliases(tc.event)
			for _, m := range ev.EvaluateEvent(tc.event) {
				if m.RuleTitle == tc.title {
					return
				}
			}
			t.Errorf("%q did not fire on %s. Its detection block covers this OS, so a "+
				"single-OS logsource.product has been (re-)added and the gate is now "+
				"silently deleting the other half of the rule.", tc.title, tc.platform)
		})
	}
}
