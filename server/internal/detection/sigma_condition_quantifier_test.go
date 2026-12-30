package detection

import (
	"strings"
	"testing"
)

// SigmaHQ writes exclusions as a quantifier in the MIDDLE of the condition:
//
//	condition: selection and not 1 of filter_main_* and not 1 of filter_optional_*
//
// The compiler only recognised a quantifier that was the WHOLE condition (an
// anchored regexp). Mid-expression, the tokeniser resolved "1" as a selection
// name — absent, so false — read "not 1" as TRUE, then hit "of", recognised
// neither "and" nor "or", and returned what it had, **silently discarding the
// rest of the condition**. The rule compiled to `selection` alone: every
// exclusion it carried was gone, and the only trace was a slog.Debug line.
//
// Measured on the live fleet before the fix: 357 of 2,297 enabled DB Sigma
// rules carry a mid-expression quantifier and were evaluated without their
// filters. Three of them produced ~420 alerts/day of pure noise on benign
// Windows telemetry — the top ongoing source in a 124k-alert backlog.
//
// The detection engine's sigma-go evaluates these rules correctly, so the two
// engines silently disagreed on the same rule (docs/検知ルールの二重管理とデプロイ.md).
func TestConditionQuantifierMidExpression(t *testing.T) {
	// The shape of the real rule: a system-DLL name list, excluded when the load
	// comes from a system directory.
	const rule = `
title: Quantifier Mid Expression
logsource:
    category: image_load
    product: windows
detection:
    selection:
        ImageLoaded|endswith:
            - '\perfnet.dll'
    filter_main_generic:
        ImageLoaded|contains:
            - 'C:\Windows\System32\'
            - 'C:\Windows\SysWOW64\'
    condition: selection and not 1 of filter_main_*
`

	fires := func(t *testing.T, imageLoaded string) bool {
		t.Helper()
		ev := NewSigmaEvaluator()
		if err := ev.loadDBRule(rule, nil, 7, []string{"windows"}, ""); err != nil {
			t.Fatalf("load: %v", err)
		}
		event := map[string]interface{}{
			"type": "image_load", "platform": "windows",
			"image_loaded": imageLoaded,
			"process_name": "svchost.exe",
		}
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == "Quantifier Mid Expression" {
				return true
			}
		}
		return false
	}

	t.Run("the exclusion applies", func(t *testing.T) {
		if fires(t, `C:\Windows\System32\perfnet.dll`) {
			t.Error("a System32 DLL load matched a rule whose filter_main_generic exists " +
				"to exclude exactly that. The exclusion half of the condition is being " +
				"dropped, so the rule fires on every benign load of these DLL names.")
		}
	})

	t.Run("and the detection still fires", func(t *testing.T) {
		if !fires(t, `C:\Users\v\AppData\Local\Temp\perfnet.dll`) {
			t.Error("the sideloading case stopped matching — the fix has suppressed the " +
				"detection instead of scoping it")
		}
	})
}

// A condition the compiler cannot fully parse must fail to compile, not compile
// to whatever prefix it managed to read.
//
// Returning the prefix is what turned an unrecognised "of" into a rule with no
// exclusions. A rule that fails to load is reported and counted; a rule that
// loads with half its condition is indistinguishable from a working one.
func TestConditionRefusesPartialParse(t *testing.T) {
	const rule = `
title: Unparsable Condition
detection:
    selection:
        CommandLine|contains: 'whoami'
    condition: selection and whoops @@ selection
`
	ev := NewSigmaEvaluator()
	err := ev.loadDBRule(rule, nil, 5, nil, "")
	if err == nil {
		t.Fatal("a condition with tokens the compiler does not understand loaded " +
			"successfully. It will have silently kept only the part it could read.")
	}
	if !strings.Contains(err.Error(), "unparsed trailing tokens") {
		t.Errorf("error was %q; it should name the unparsed remainder so the rule can be fixed", err)
	}
}

// The quantifier forms must keep working as a whole condition too — that path
// was a separate anchored regexp before and is now the same code.
func TestConditionQuantifierWholeCondition(t *testing.T) {
	mk := func(cond string) string {
		return `
title: Whole Condition Quantifier
detection:
    sel_a:
        CommandLine|contains: 'alpha'
    sel_b:
        CommandLine|contains: 'beta'
    condition: ` + cond + `
`
	}
	fires := func(t *testing.T, cond, cmdline string) bool {
		t.Helper()
		ev := NewSigmaEvaluator()
		if err := ev.loadDBRule(mk(cond), nil, 5, nil, ""); err != nil {
			t.Fatalf("load %q: %v", cond, err)
		}
		event := map[string]interface{}{"type": "process", "command_line": cmdline}
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == "Whole Condition Quantifier" {
				return true
			}
		}
		return false
	}

	cases := []struct {
		cond, cmdline string
		want          bool
	}{
		{"1 of sel_*", "alpha only", true},
		{"1 of sel_*", "gamma only", false},
		{"all of sel_*", "alpha only", false},
		{"all of sel_*", "alpha and beta", true},
		{"all of them", "alpha and beta", true},
		{"1 of them", "beta only", true},
		{"any of sel_*", "beta only", true},
	}
	for _, tc := range cases {
		t.Run(tc.cond+" / "+tc.cmdline, func(t *testing.T) {
			if got := fires(t, tc.cond, tc.cmdline); got != tc.want {
				t.Errorf("condition %q on %q = %v, want %v", tc.cond, tc.cmdline, got, tc.want)
			}
		})
	}
}
