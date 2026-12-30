//go:build windows

package windows

import (
	"testing"
	"time"
)

// xml104Captured is copied verbatim from ENDPOINT-01 (EvtRender output of System
// 104, EventRecordID 284199): a test-only log "EDR-P4-29-Test" was created,
// backed up with `wevtutil epl` and cleared with `wevtutil cl` at
// 2026-12-08T08:50:07Z with the operator's approval (P4-29). The verify EC2
// received it 8 s later and the detector alert read "...消去されました: System".
//
// xml104System and xml1102 are NOT captured — they follow the same manifest
// (LogFileCleared under <UserData>). Clearing System or Security for real would
// destroy audit records, so they were not produced on an endpoint.
const (
	xml104Captured = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog' Guid='{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}'/><EventID>104</EventID><Version>1</Version><Level>4</Level><Task>104</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-08T08:50:07.5806801Z'/><EventRecordID>284199</EventRecordID><Correlation/><Execution ProcessID='1236' ThreadID='6384'/><Channel>System</Channel><Computer>WIN-ENDPOINT-01</Computer><Security UserID='S-1-5-18'/></System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserName>SYSTEM</SubjectUserName><SubjectDomainName>NT AUTHORITY</SubjectDomainName><Channel>EDR-P4-29-Test</Channel><BackupPath></BackupPath><ClientProcessId>8060</ClientProcessId><ClientProcessStartKey>182114309931959421</ClientProcessStartKey></LogFileCleared></UserData></Event>`
	xml104System   = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog' Guid='{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}'/><EventID>104</EventID><TimeCreated SystemTime='2026-12-08T01:02:03.4567890Z'/><Channel>System</Channel><Computer>WIN-ENDPOINT-01</Computer></System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserName>Administrator</SubjectUserName><SubjectDomainName>WIN-ENDPOINT-01</SubjectDomainName><Channel>System</Channel><BackupPath></BackupPath></LogFileCleared></UserData></Event>`
	xml1102        = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog' Guid='{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}'/><EventID>1102</EventID><TimeCreated SystemTime='2026-12-08T01:02:03.4567890Z'/><Channel>Security</Channel><Computer>WIN-ENDPOINT-01</Computer></System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserSid>S-1-5-21-1-2-3-500</SubjectUserSid><SubjectUserName>Administrator</SubjectUserName><SubjectDomainName>WIN-ENDPOINT-01</SubjectDomainName><SubjectLogonId>0x3e7</SubjectLogonId></LogFileCleared></UserData></Event>`
)

// A 104 is always written to the System log, whichever log was cleared. The
// alert must name the cleared log, not the log the event was read from —
// before P4-29 the captured clear of a test log reached the console as "System".
func TestEventLogClear104NamesTheClearedLog(t *testing.T) {
	cases := []struct {
		name, xml, watched, want string
	}{
		{"104 captured (test log)", xml104Captured, "System", "EDR-P4-29-Test"},
		{"104 System", xml104System, "System", "System"},
		{"1102 has no UserData channel", xml1102, "Security", "Security"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := parseEventLogClear(tc.xml)
			if got := clearedChannel(tc.watched, ev); got != tc.want {
				t.Fatalf("channel = %q, want %q", got, tc.want)
			}
			if ev.user == "" {
				t.Fatalf("user is empty")
			}
		})
	}
}

// SystemTime carries 7 fractional digits. A parse failure leaves when=now,
// which still emits once but moves the watermark to the poll time instead of
// the event time.
func TestEventLogClearParsesSevenDigitSystemTime(t *testing.T) {
	ev := parseEventLogClear(xml104Captured)
	want := time.Date(2026, 12, 8, 8, 50, 7, 580680100, time.UTC)
	if !ev.when.Equal(want) {
		t.Fatalf("when = %v, want %v", ev.when, want)
	}
	if ev.user != "SYSTEM" {
		t.Fatalf("user = %q", ev.user)
	}
}
