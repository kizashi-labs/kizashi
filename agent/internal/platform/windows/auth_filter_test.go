// auth_filter_test.go — parseAuthEvent の「意図的な除外」と「実装の欠陥」が
// 呼び出し側から区別できること。ビルドタグ無しで Linux の CI でも走る。
//
// drain はこの区別でカウンタを分ける。混ざると、警告の内訳を読んだ人が
// 動いているものを疑う (2026-10-08, ENDPOINT-01)。

package windows

import (
	"errors"
	"fmt"
	"testing"
)

func authXML(eventID int, data map[string]string) string {
	s := fmt.Sprintf(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System><EventID>%d</EventID>
  <TimeCreated SystemTime='2026-10-08T09:00:00.000000000Z'/></System>
  <EventData>`, eventID)
	for k, v := range data {
		s += fmt.Sprintf("<Data Name='%s'>%s</Data>", k, v)
	}
	return s + "</EventData></Event>"
}

// **無人の端末が出すのはこれである。** サービスは SYSTEM でログオンするので、
// 人が触らない箱は SYSTEM の 4624/4634/4672 しか出さない。設計どおりの除外で
// あり、失敗ではない。ENDPOINT-01 の「パース失敗 4」の中身がこれだった。
func TestServiceAccountLogonIsFilteredNotAFailure(t *testing.T) {
	for _, id := range []int{4624, 4634, 4672} {
		for _, user := range []string{"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-1", "UMFD-0", "-"} {
			_, err := parseAuthEvent(authXML(id, map[string]string{
				"TargetUserName": user, "SubjectUserName": user, "LogonType": "5",
			}))
			if err == nil {
				t.Errorf("EventID %d / %s は除外されるべきです", id, user)
				continue
			}
			if !errors.Is(err, errAuthEventFiltered) {
				t.Errorf("EventID %d / %s: 意図的な除外が失敗として数えられます: %v", id, user, err)
			}
		}
	}
}

// Kerberoasting に当たらない 4769 も設計どおりの除外。ドメインコントローラでは
// 毎秒数千件出るので、これが「失敗」に入ると内訳が意味を失う。
func TestNonRoastable4769IsFilteredNotAFailure(t *testing.T) {
	_, err := parseAuthEvent(authXML(4769, map[string]string{
		"TargetUserName": "alice@CORP.LOCAL",
		"ServiceName":    "krbtgt/CORP.LOCAL",
		// AES。Kerberoasting の条件ではない。
		"TicketEncryptionType": "0x12",
	}))
	if !errors.Is(err, errAuthEventFiltered) {
		t.Errorf("弱い暗号でない 4769 は除外であって失敗ではありません: %v", err)
	}
}

// 扱わない EventID も除外。
func TestUnhandledEventIDIsFiltered(t *testing.T) {
	_, err := parseAuthEvent(authXML(4648, map[string]string{"TargetUserName": "alice"}))
	if !errors.Is(err, errAuthEventFiltered) {
		t.Errorf("扱わない EventID は除外であって失敗ではありません: %v", err)
	}
}

// 逆側。**壊れた XML は本当の欠陥なので、除外と同じ数字に入れてはいけない。**
func TestMalformedXMLIsAFailureNotFiltered(t *testing.T) {
	_, err := parseAuthEvent(`<Event><System><EventID>4625</EventID>`)
	if err == nil {
		t.Fatal("壊れた XML がエラーになりません")
	}
	if errors.Is(err, errAuthEventFiltered) {
		t.Errorf("XML の破損が「対象外」として黙殺されます: %v", err)
	}
}

// 本物の失敗ログオンは通ること。T1110 の入力はこれであり、除外の網で
// 落としていないことを押さえる。
func TestRealFailedLogonStillPasses(t *testing.T) {
	evt, err := parseAuthEvent(authXML(4625, map[string]string{
		"TargetUserName": "administrator",
		"IpAddress":      "203.0.113.9",
		"LogonType":      "10",
		"FailureReason":  "%%2313",
	}))
	if err != nil {
		t.Fatalf("RDP の失敗ログオンが落ちています。T1110 の入力です: %v", err)
	}
	if evt.Action != "failed" || evt.Success {
		t.Errorf("Action=%q Success=%v, want failed/false", evt.Action, evt.Success)
	}
	if evt.SourceIP != "203.0.113.9" {
		t.Errorf("SourceIP = %q。総当たりの発信元です", evt.SourceIP)
	}
}
