package scheduler

import (
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ALERT_AUTO_CLOSE_DAYS の読み取り。
//
// **既定を「無効」にしないこと。** 設定しないと効かない安全装置は、設定し
// 忘れと区別がつきません。この repo には compose が env を配っておらず検査が
// 丸ごと素通りした前例があります。
func TestStaleAlertCloserDefaultsToClosing(t *testing.T) {
	t.Setenv("ALERT_AUTO_CLOSE_DAYS", "")
	t.Setenv("ALERT_AUTO_CLOSE_MAX_SEVERITY", "")

	c := NewStaleAlertCloser(nil)
	if c.days != staleAlertCloserDefaultDays {
		t.Errorf("既定が %d 日になっていません: %d", staleAlertCloserDefaultDays, c.days)
	}
	if c.days <= 0 {
		t.Error("既定で停止しています。設定し忘れと区別がつきません")
	}
}

func TestStaleAlertCloserEnvOverrides(t *testing.T) {
	for _, tt := range []struct {
		name       string
		days, sev  string
		wantDays   int
		wantMaxSev int
	}{
		{"日数を指定", "30", "", 30, 0},
		{"0 で停止できる", "0", "", 0, 0},
		{"重大度で絞る", "", "5", staleAlertCloserDefaultDays, 5},
		{"読めない日数は既定", "しばらく", "", staleAlertCloserDefaultDays, 0},
		{"負の日数は既定", "-1", "", staleAlertCloserDefaultDays, 0},
		{"読めない重大度は絞らない", "", "たかい", staleAlertCloserDefaultDays, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ALERT_AUTO_CLOSE_DAYS", tt.days)
			t.Setenv("ALERT_AUTO_CLOSE_MAX_SEVERITY", tt.sev)
			c := NewStaleAlertCloser(nil)
			if c.days != tt.wantDays {
				t.Errorf("days = %d, want %d", c.days, tt.wantDays)
			}
			if c.maxSeverity != tt.wantMaxSev {
				t.Errorf("maxSeverity = %d, want %d", c.maxSeverity, tt.wantMaxSev)
			}
		})
	}
}

// **止められること。** 規制対応で「未対応のまま保持する」運用がありえます。
func TestStaleAlertCloserCanBeDisabled(t *testing.T) {
	t.Setenv("ALERT_AUTO_CLOSE_DAYS", "0")
	if c := NewStaleAlertCloser(nil); c.days != 0 {
		t.Errorf("ALERT_AUTO_CLOSE_DAYS=0 で止まりません: days=%d", c.days)
	}
}

// data_retention が open を対象にしていないこと ——「閉じる人」が要る理由。
//
// **この検査が守っているのは実装ではなく前提です。** 保持期間の条件から
// open が外れている限り、閉じる仕組みが無ければアラートは永久に溜まります。
// 検証EC2 で 280,975 件になりました。もし将来 retention 側が open も
// 消すようになったなら、このワーカーの存在理由が変わるので、そのときは
// ここが落ちて考え直す機会になります。
func TestRetentionDoesNotCoverOpenAlerts(t *testing.T) {
	t.Skip("公開版は data_retention_handler.go を同梱しない（読む相手が無い）")
	b, err := os.ReadFile("../api/handlers/data_retention_handler.go")
	if err != nil {
		t.Fatalf("data_retention_handler.go を読めません: %v", err)
	}
	src := srcscan.Code(b)

	i := strings.Index(src, `"alerts":`)
	if i < 0 {
		t.Fatal("alerts の retentionSpec が見つかりません。走査が届いていません")
	}
	line := src[i:]
	if j := strings.IndexByte(line, '\n'); j > 0 {
		line = line[:j]
	}
	if !strings.Contains(line, "status IN") {
		t.Fatalf("alerts の retentionSpec に status 条件がありません: %s", line)
	}
	if strings.Contains(line, "'open'") {
		t.Errorf("retention が open も消すようになっています: %s\n"+
			"それなら StaleAlertCloser の役割が変わります。どちらが閉じるのかを決め直してください", line)
	}
}
