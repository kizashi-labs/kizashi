// auth_parse.go — Security チャネルのイベント XML を AuthEvent に変換する純粋関数。
//
// auth_query.go と同じ理由でビルドタグを付けていない。ここは syscall を一切
// 呼ばず、XML 文字列を構造体に変換するだけなので、Linux の CI でも実行できる。
// 収集経路そのものは windows タグ配下にあり CI では動かないため、フィールドの
// 取り違え — 実機で判明した「認証イベント0件」も、Kerberos フィールドが
// 一つも無かったことも、どちらもこの形の欠陥だった — を捕まえられる唯一の
// 場所がここになる。
// auth_parse.go — Security イベント XML を AuthEvent へ変換する純粋処理。
//
// auth_query.go と同じ理由でビルドタグを付けていない。auth_collector.go は windows
// タグ配下にあり Linux CI から一度もコンパイルもテストもされないため、そこに置いた
// 変換ロジックの誤りは実機に出るまで誰にも見えない。2026-08-05 の実機計測で、
// 4648(明示的資格情報でのログオン**試行**)を「ログオン成功」として扱っていたことが
// 判明した——存在しないアカウントへの失敗ログオンから severity 8 の
// 「ブルートフォース成功＝アカウント侵害」アラートが捏造されていた。
// syscall を含まない変換部分をここに置けば、どのプラットフォームの CI でも回帰を止められる。

package windows

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/google/uuid"
)

// errAuthEventFiltered marks an event parseAuthEvent drops **on purpose**:
// a service-account logon, a 4769 that is not Kerberoasting, an id outside the
// five we handle. It is not a failure, and it must not be counted as one.
//
// 2026-10-08, 検証端末 ENDPOINT-01。購読の定期報告が「1 件も配送されていません／
// パース失敗 4」を出し続けていた。この「パース失敗」には**意図的な除外も
// 入っていた**ため、読んだ側は「イベントは取れているのに実装が落としている」
// と読む。実際には SYSTEM のログオンを設計どおり捨てただけで、しかも同じ
// 警告文が「監査ポリシを確認してください」と案内していた——**真因と案内が
// 逆を向いていた。** 数え分けなければ、この警告は読むたびに人を誤らせる。
var errAuthEventFiltered = errors.New("収集対象外")

// winEventXML is a minimal representation of a Windows Event Log XML record.
type winEventXML struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		EventID uint32 `xml:"EventID"`
		// EventRecordID は Security チャネル内の記録番号。重複排除にだけ使い、
		// サーバへ送る AuthEvent には載せない (auth_dedup.go)。
		EventRecordID uint64 `xml:"EventRecordID"`
		TimeCreated   struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

// parseAuthEvent parses a Windows event XML string into an AuthEvent.
//
// 記録番号も要る呼び出し側は parseAuthEventRecord を使う。ここは drain と
// auth_parse_test.go の 11 箇所が呼んでいるので、形を変えない。
func parseAuthEvent(xmlStr string) (collector.AuthEvent, error) {
	evt, _, err := parseAuthEventRecord(xmlStr)
	return evt, err
}

// parseAuthEventRecord は AuthEvent と、その Security ログ上の記録番号
// (System/EventRecordID) を返す。読めなければ 0。
//
// **記録番号は、同じイベントを二度掴んだことを見分けられる唯一の値である。**
// AuthEvent.ID は下で毎回 uuid.New() を振るので、再送された同一イベントも
// 別の ID を持つ——サーバ側の重複排除がポーリング経路の 38,488 行
// (相異なるのは 7 件) を止められなかったのはこのためである。仕組みと実測は
// auth_dedup.go に書いた。
//
// **解析をもう一度走らせるのではなく、ここで一緒に返す。** 別関数で
// unmarshal し直すと「壊れていたら 0 を返す」という分岐が増え、失敗を値で
// 片付けている箇所として数えられる (internal/agentcontract の上限)。既に
// ある下の err 返しで足りる。
func parseAuthEventRecord(xmlStr string) (collector.AuthEvent, uint64, error) {
	// Strip the default namespace so Go's xml package matches element names simply.
	xmlStr = strings.Replace(xmlStr,
		` xmlns='http://schemas.microsoft.com/win/2004/08/events/event'`, "", 1)

	var raw winEventXML
	if err := xml.Unmarshal([]byte(xmlStr), &raw); err != nil {
		return collector.AuthEvent{}, 0, fmt.Errorf("xml parse: %w", err)
	}

	ts, err := time.Parse("2006-01-02T15:04:05.000000000Z", raw.System.TimeCreated.SystemTime)
	if err != nil {
		ts, err = time.Parse("2006-01-02T15:04:05Z", raw.System.TimeCreated.SystemTime)
		if err != nil {
			ts = time.Now()
		}
	}

	// Build a name→value lookup from EventData.
	data := make(map[string]string, len(raw.EventData.Data))
	for _, d := range raw.EventData.Data {
		data[d.Name] = d.Value
	}

	evt := collector.AuthEvent{
		ID:        uuid.New().String(),
		Timestamp: ts,
		Username:  authFirstNonEmpty(data["TargetUserName"], data["SubjectUserName"]),
		SourceIP:  authFirstNonEmpty(data["IpAddress"], data["WorkstationName"]),
		// Raw Windows LogonType (3=Network, 10=RemoteInteractive/RDP, ...). Present
		// on 4624/4625; "" for events that don't carry it. Feeds the off-hours-login
		// UEBA feature and Sigma 4624/4625 LogonType rules (T1078).
		LogonType: data["LogonType"],
		// Raw Security-log event id. Until 2026-08-14 this was dropped, and the
		// comment below on 4648 recorded the consequence: "auth events carry no
		// EventID field". Account-manipulation events (4765/4766) are
		// indistinguishable from one another and from a privilege grant without
		// it, so SID-History could not be detected at all.
		//
		// Carried for every handled id, not just the new ones — the wire should
		// describe what happened. Which ids the Sigma layer is allowed to match on
		// is a separate decision, made in the server's alias layer
		// (addPipelineSigmaAliases), because exposing 4624/4625 to the
		// curate-enabled `service: security` rule corpus is an unmeasured change
		// in alert volume.
		EventID: raw.System.EventID,
	}

	switch raw.System.EventID {
	case 4624: // Successful logon
		evt.Action = "login"
		evt.Success = true
		evt.AuthMethod = logonTypeToMethod(data["LogonType"])
	case 4625: // Failed logon
		evt.Action = "failed"
		evt.Success = false
		evt.FailReason = authFirstNonEmpty(data["FailureReason"], data["SubStatus"])
	case 4634: // Logoff
		evt.Action = "logout"
		evt.Success = true
	case 4672: // Special privileges assigned (privilege escalation)
		evt.Action = "privilege"
		evt.Success = true
		evt.Username = authFirstNonEmpty(data["SubjectUserName"], data["TargetUserName"])
	case 4769: // Kerberos service ticket requested (TGS-REQ)
		// Only the tickets Kerberoasting produces are forwarded — a weak cipher,
		// a real account, a real service. 4769 is per-service-ticket on a domain
		// controller, so the unfiltered stream is thousands per second of a
		// workstation fetching a ticket for a file share. See
		// collector.KerberoastableTicket for the full reasoning and for what
		// this deliberately does not send.
		if !collector.KerberoastableTicket(
			data["TargetUserName"], data["ServiceName"], data["TicketEncryptionType"]) {
			return collector.AuthEvent{}, 0, fmt.Errorf(
				"%w: 4769 は Kerberoasting の条件に合致しません", errAuthEventFiltered)
		}
		evt.Action = "kerberos_service_ticket"
		evt.Success = data["Status"] == "" || data["Status"] == "0x0"
		evt.AuthMethod = "kerberos"
		evt.TargetSPN = data["ServiceName"]
		evt.TicketEncryptionType = data["TicketEncryptionType"]
		evt.Username = data["TargetUserName"]
		// 4769 puts the requesting host in IpAddress; there is no
		// WorkstationName on this event, so the generic fallback above may have
		// left it empty.
		evt.SourceIP = data["IpAddress"]
	case 4765, 4766: // SID History added to an account / attempt failed (T1134.005)
		// これはログオンではなくアカウント操作である。Action を "failed" にしては
		// **ならない**——AuthAttackScorer の失敗カウンタに入り、ブルートフォースの
		// 誤検知になる。4648 で実際に起きた形と同じである。
		//
		// Success は素直に成否を写すが、それだけでは engine.go 側の
		// authSucceeded() が `success: false` を失敗として数えてしまうため、
		// 呼び出し側でアカウント操作イベントを除外している(engine.go)。
		// 4648 のコメントが「復活させるなら AuthAttackScorer 側の除外もセットで
		// 要る」と書いていたとおりの手順である。
		evt.Action = "privilege"
		evt.Success = raw.System.EventID == 4765
		// TargetUserName は SID-History を**付与された**アカウント、
		// SubjectUserName は付与した側。狙われた側を主体として記録する。
		evt.Username = authFirstNonEmpty(data["TargetUserName"], data["SubjectUserName"])
	// 4648 (logon attempted using explicit credentials) is deliberately NOT mapped.
	// It records that a process SUPPLIED credentials — it says nothing about whether
	// the logon succeeded. Mapping it to Success=true fabricated logins that never
	// happened: APIs like PrincipalContext.ValidateCredentials emit 4625 AND 4648 for
	// the same failed attempt, so AuthAttackScorer saw "many failures, then a
	// success" and raised a severity-8 "account compromised" alert against accounts
	// that do not exist (validation host, 2026-08-05).
	//
	// AuthEvent has no way to say "attempt, outcome unknown" — Success is a bool.
	// Dropping it is therefore strictly better than lying about the outcome.
	// Reinstating it needs an outcome-neutral representation on the wire AND a
	// matching skip in AuthAttackScorer, not just this case re-added.
	//
	// (2026-08-14: the original wording of this comment also said "auth events
	// carry no EventID field". That is no longer true — AuthEvent.EventID was
	// added for 4765/4766 — but it does not change the verdict here. 4648's
	// problem is the missing outcome, not the missing id, and the skip in
	// AuthAttackScorer that 4765/4766 now has is exactly the second half this
	// comment asked for.)
	default:
		return collector.AuthEvent{}, 0, fmt.Errorf(
			"%w: 扱わない EventID %d", errAuthEventFiltered, raw.System.EventID)
	}

	// Skip system/noise accounts that generate high-frequency, low-value events.
	// This is the branch that fires on an unattended host: ssm-agent and every
	// other service logs on as SYSTEM, so a box nobody is sitting at produces
	// 4624/4634/4672 for service accounts and nothing else. Expected, not broken.
	switch evt.Username {
	case "", "-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "DWM-1", "DWM-2", "UMFD-0", "UMFD-1":
		return collector.AuthEvent{}, 0, fmt.Errorf(
			"%w: システムアカウント %q", errAuthEventFiltered, evt.Username)
	}

	return evt, raw.System.EventRecordID, nil
}

// logonTypeToMethod maps Windows logon type codes to human-readable method names.
func logonTypeToMethod(logonType string) string {
	switch logonType {
	case "2":
		return "interactive"
	case "3":
		return "network"
	case "4":
		return "batch"
	case "5":
		return "service"
	case "7":
		return "unlock"
	case "8":
		return "network_cleartext"
	case "9":
		return "new_credentials"
	case "10":
		return "remote_interactive"
	case "11":
		return "cached_interactive"
	default:
		return "unknown"
	}
}

// authFirstNonEmpty returns the first non-empty, non-dash string value.
func authFirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" && v != "-" {
			return v
		}
	}
	return ""
}
