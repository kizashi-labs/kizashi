package remediation

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/edr-platform/server/internal/notification"
)

// 規則のタグと、警報が実際に出すタグの形（台帳 P5-48）。
func TestTagMatchesTheShapesAlertsActuallyCarry(t *testing.T) {
	cases := []struct {
		rule, alert string
		want        bool
	}{
		{"t1110", "attack.t1110", true},        // Sigma の形
		{"t1110", "T1110", true},               // 待機系の形
		{"t1110", "attack.t1110.001", true},    // 副技法
		{"t1110", "attack.t11100", false},      // 別の技法の頭だけ一致
		{"t1110.001", "attack.t1110", false},   // 副技法の規則は親に当たらない
		{"hash", "hash", true},                 // IOC の種類
		{"ioc_match", "ioc", false},            // 以前の語彙は IOC の警報に当たらなかった
		{"brute_force", "attack.t1110", false}, // 同上
		{"", "t1110", false},
	}
	for _, c := range cases {
		if got := tagMatches(c.rule, c.alert); got != c.want {
			t.Errorf("tagMatches(%q, %q) = %v, want %v", c.rule, c.alert, got, c.want)
		}
	}
}

// 組み込みの rem-002〜004 が、実際の警報のタグで当たること。以前は語彙が食い違い、
// 有効でも一度も当たらなかった。rem-002・rem-003 は既定で無効なので、条件だけを見る。
func TestBuiltinRulesMatchRealAlertTags(t *testing.T) {
	e := NewEngine(nil, nil)
	byID := map[string]*RemediationRule{}
	for _, r := range BuiltinRules() {
		byID[r.ID] = r
	}
	cases := []struct {
		id       string
		severity int
		tags     []string
		want     bool
	}{
		{"rem-002-ransomware-response", 8, []string{"attack.impact", "attack.t1486"}, true},
		{"rem-003-malware-quarantine", 8, []string{"ioc", "hash"}, true}, // ハッシュの IOC（alert_pipeline の iocTags）
		{"rem-003-malware-quarantine", 8, []string{"ioc", "domain"}, false},
		{"rem-004-brute-force-block", 6, []string{"attack.credential_access", "attack.t1110.001"}, true},
		{"rem-004-brute-force-block", 6, []string{"T1110"}, true}, // 待機系
		{"rem-004-brute-force-block", 6, []string{"attack.t1078"}, false},
	}
	for _, c := range cases {
		r := byID[c.id]
		if r == nil {
			t.Fatalf("%s が組み込みにありません", c.id)
		}
		if got := e.triggerMatches(r.Trigger, "alert", c.severity, c.tags); got != c.want {
			t.Errorf("%s に %v（深刻度 %d）: 当たる=%v, want %v", c.id, c.tags, c.severity, got, c.want)
		}
	}
	// 既定の有効・無効（2026-12-04 の判断）。
	for id, want := range map[string]bool{
		"rem-001-critical-isolate":    true,
		"rem-002-ransomware-response": false,
		"rem-003-malware-quarantine":  false,
		"rem-004-brute-force-block":   true,
	} {
		if byID[id].Enabled != want {
			t.Errorf("%s の既定の有効 = %v, want %v", id, byID[id].Enabled, want)
		}
	}
}

// 警報の元のイベントから対象を引く。
func TestTargetFromEvent(t *testing.T) {
	file := TargetFromEvent(map[string]interface{}{"path": "/tmp/evil.bin", "pid": uint32(4321), "process_name": "curl"})
	if file.FilePath != "/tmp/evil.bin" || file.PID != "4321" || file.ProcessName != "curl" {
		t.Errorf("ファイルのイベント: %+v", file)
	}
	proc := TargetFromEvent(map[string]interface{}{"image_path": `C:\Users\x\a.exe`, "pid": float64(77)})
	if proc.FilePath != `C:\Users\x\a.exe` || proc.PID != "77" {
		t.Errorf("プロセスのイベント: %+v", proc)
	}
	none := TargetFromEvent(map[string]interface{}{"pid": 0})
	if none.FilePath != "" || none.PID != "" {
		t.Errorf("pid 0 とパス無しは空のはず: %+v", none)
	}
}

// JSON を map に読んだイベントの 7 桁の pid は、指数表記にならず 10 進の整数で渡る
// （#2223 の Codex の指摘。fmt.Sprint だと "1.234567e+06" になり kill_process が断る）。
func TestTargetPIDFromJSONIsADecimalInteger(t *testing.T) {
	var event map[string]interface{}
	if err := json.Unmarshal([]byte(`{"pid": 1234567, "process_name": "x", "path": "/tmp/x"}`), &event); err != nil {
		t.Fatal(err)
	}
	got := TargetFromEvent(event)
	if got.PID != "1234567" {
		t.Fatalf("PID = %q, want 1234567", got.PID)
	}
	if _, err := strconv.ParseUint(got.PID, 10, 32); err != nil {
		t.Errorf("kill_process が読めない形です: %v", err)
	}
}

// 規則に file_path が無くても、対象のパスで検疫に進む（NATS が無いのでそこで止まる
// ＝パスの検査は通った）。対象が無ければ今までどおり「パスが無い」で送らない。
func TestQuarantineUsesTheAlertTargetPath(t *testing.T) {
	e := NewEngine(nil, nil)
	rule := &RemediationRule{ID: "q", Name: "q", Enabled: true, Actions: []RemediationAction{{Type: "quarantine_file"}}}

	with := e.executeRuleFor(context.Background(), rule, "a1", "agent", AlertTarget{FilePath: "/tmp/evil.bin"})
	if msg := with.Actions[0].Message; strings.Contains(msg, "no target file path") {
		t.Errorf("対象のパスがあるのに「パスが無い」で止まりました: %s", msg)
	}
	without := e.executeRuleFor(context.Background(), rule, "a1", "agent", AlertTarget{})
	if msg := without.Actions[0].Message; !strings.Contains(msg, "no target file path") {
		t.Errorf("対象が無いなら送らないはず: %s", msg)
	}
}

// 規則に値が書かれていれば、そちらを優先する。
func TestRuleParamsWinOverTheAlertTarget(t *testing.T) {
	if got := firstNonEmpty("/from/rule", "/from/alert"); got != "/from/rule" {
		t.Errorf("got %q", got)
	}
	if got := firstNonEmpty("", "/from/alert"); got != "/from/alert" {
		t.Errorf("got %q", got)
	}
}

type fakeNotifier struct {
	mu       sync.Mutex
	channels int
	res      notification.NotifyResult
	got      []*notification.AlertNotification
}

func (f *fakeNotifier) Notify(_ context.Context, n *notification.AlertNotification) notification.NotifyResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, n)
	return f.res
}
func (f *fakeNotifier) EnabledChannels() int { return f.channels }

// notify は通知チャンネルへ届け、届いた数で成否を決める。以前は購読者の居ない
// NATS の subject に出して「published」を成功としていた（台帳 P5-48）。
func TestNotifyGoesToTheNotificationChannels(t *testing.T) {
	rule := &RemediationRule{ID: "n", Name: "Brute Force: Notify", Enabled: true,
		Actions: []RemediationAction{{Type: "notify", Params: map[string]string{"message": "brute force"}}}}
	cases := []struct {
		name     string
		f        *fakeNotifier
		wantOK   bool
		wantSent bool
	}{
		{"届いた", &fakeNotifier{channels: 1, res: notification.NotifyResult{Eligible: 1, Sent: 1}}, true, true},
		{"チャンネルが無い", &fakeNotifier{channels: 0}, false, false},
		{"深刻度で外れた", &fakeNotifier{channels: 1, res: notification.NotifyResult{Eligible: 0}}, false, true},
		{"全部落ちた", &fakeNotifier{channels: 1, res: notification.NotifyResult{Eligible: 1, Failed: 1, FailedNames: []string{"slack"}}}, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := NewEngine(nil, nil)
			e.SetNotifier(c.f)
			log := e.executeRuleFor(context.Background(), rule, "alert-1", "agent-1", AlertTarget{Hostname: "h1", Severity: 6})
			a := log.Actions[0]
			if a.Success != c.wantOK {
				t.Errorf("成否 = %v, want %v（%s）", a.Success, c.wantOK, a.Message)
			}
			if sent := len(c.f.got) > 0; sent != c.wantSent {
				t.Fatalf("Notify を呼んだ = %v, want %v", sent, c.wantSent)
			}
			if c.wantSent {
				n := c.f.got[0]
				if n.AlertID != "alert-1" || n.Severity != 6 || n.RuleName != "Brute Force: Notify" || !strings.Contains(n.Title, "brute force") {
					t.Errorf("通知の中身: %+v", n)
				}
			}
		})
	}
}
