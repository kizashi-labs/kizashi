package scheduler

import (
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **既定は「無効」ではありません。**
//
// 設定しないと効かない安全装置は、設定し忘れと区別がつきません。この repo
// には compose が env を配っておらず検査が丸ごと素通りした前例があります。
func TestTheCloserRunsWithoutBeingConfigured(t *testing.T) {
	t.Setenv("INCIDENT_AUTO_CLOSE_DAYS", "")
	t.Setenv("INCIDENT_AUTO_CLOSE_MAX_SEVERITY", "")
	c := NewStaleIncidentCloser(nil)

	if c.days != staleIncidentCloserDefaultDays {
		t.Errorf("days = %d, want %d。**設定しなければ動かない安全装置は、"+
			"設定し忘れと同じ姿です**", c.days, staleIncidentCloserDefaultDays)
	}
	if c.days <= 0 {
		t.Error("既定で無効になっています")
	}
}

// **止められること。** 規制対応で「未対応のまま保持する」ことを
// 求められる運用があります。
func TestZeroDaysStopsIt(t *testing.T) {
	t.Setenv("INCIDENT_AUTO_CLOSE_DAYS", "0")
	if c := NewStaleIncidentCloser(nil); c.days != 0 {
		t.Errorf("days = %d, want 0。**止めたいときに止められません**", c.days)
	}
}

// **読めなかった設定を、黙って既定で上書きしない。**
//
// 「90 日で閉じるつもりが 0 だった」と「書き間違えた」は別の事実です。
// 既定に落とすこと自体は正しいので、ここでは**落ちた先が既定であること**を
// 留めます（警告を出すことは `slog` 側の仕事）。
func TestUnreadableSettingsFallBackToTheDefault(t *testing.T) {
	t.Setenv("INCIDENT_AUTO_CLOSE_DAYS", "きのう")
	t.Setenv("INCIDENT_AUTO_CLOSE_MAX_SEVERITY", "たかい")
	c := NewStaleIncidentCloser(nil)

	if c.days != staleIncidentCloserDefaultDays {
		t.Errorf("days = %d, want %d", c.days, staleIncidentCloserDefaultDays)
	}
	if c.maxSeverity != staleIncidentCloserDefaultMaxSeverity {
		t.Errorf("maxSeverity = %d, want %d。**読めない値で重大度の絞りが"+
			"外れると、重大事案まで閉じます**",
			c.maxSeverity, staleIncidentCloserDefaultMaxSeverity)
	}
}

// **重大度の絞りは、既定で効いていなければなりません。**
//
// `alerts` 側は既定で絞りません (0 = 全部)。incidents は絞ります ——
// 1 件のインシデントは複数のアラートを束ねたもので、9-10 は「まだ誰も
// 見ていない重大事案」です。実測 (2026-09-06、検証EC2) で 125 件あり、
// **そのすべてを自動で閉じるのは、未対応を減らすのではなく見えなく
// することです。**
func TestHighSeverityIsNotClosedByDefault(t *testing.T) {
	t.Setenv("INCIDENT_AUTO_CLOSE_MAX_SEVERITY", "")
	c := NewStaleIncidentCloser(nil)

	if c.maxSeverity <= 0 {
		t.Fatal("**既定で重大度を絞っていません。** severity 10 の" +
			"インシデントまで自動で閉じます")
	}
	for _, sev := range []int{9, 10} {
		if sev <= c.maxSeverity {
			t.Errorf("severity %d が既定で閉じる対象に入っています"+
				"（maxSeverity=%d）", sev, c.maxSeverity)
		}
	}
	for _, sev := range []int{1, 5, 8} {
		if sev > c.maxSeverity {
			t.Errorf("severity %d が既定で対象外です（maxSeverity=%d）。"+
				"**低い重大度まで残すと、この仕組みは何も減らしません**",
				sev, c.maxSeverity)
		}
	}
}

// **`open` 以外も対象にすること。**
//
// `alerts` は `status = 'open'` だけを閉じますが、incidents には
// `investigating` と `contained` があります。どちらも「終わっていない」側で、
// 放置されれば同じように積み上がります —— 実測でも `investigating` の
// 3 件が 2026-04 から動いていません。
//
// **終わっている側 (`resolved` / `closed`) は絶対に触らないこと。**
// 触ると `resolved_at` が動き、MTTR が壊れます。
func TestTheQueryTargetsEverythingNotFinished(t *testing.T) {
	src := readSourceOrSkip(t, "stale_incident_closer.go")

	// **綴りではなく、どこから取っているかを見ます。**
	//
	// 最初は `NOT IN ('resolved', 'closed')` という文字列を探していました。
	// 語彙を `alertstatus.IncidentClosedSQL` に寄せた瞬間に落ちます ——
	// **検査が実装の書き方に縛られていて、意図を見ていませんでした。**
	// #1011 で 25 か所を1か所に寄せた直後に、自分で手書きに戻していた
	// のと同じ形です。
	if !strings.Contains(src, "NOT IN (`+alertstatus.IncidentClosedSQL+`)") {
		t.Error("**終わっていないもの全部を対象にしていません。** " +
			"`alertstatus.IncidentClosedSQL` から取ってください —— " +
			"`status = 'open'` だけだと investigating / contained が" +
			"永久に残ります")
	}
	if strings.Contains(src, "status     = 'open'") {
		t.Error("`open` だけを対象にしています")
	}
	// 経過は updated_at で測る（触られた記録があるものは、触られてから）。
	if !strings.Contains(src, "updated_at < NOW()") {
		t.Error("**created_at で測っています。** 調査中に状態を戻した" +
			"インシデントが、作成日が古いというだけで閉じられます")
	}
}

// **人が閉じたのか、仕組みが閉じたのかが分かること。**
//
// `incidents.status` の CHECK に `auto_resolved` は無いので、`alerts` の
// ようには区別できません。説明欄の印だけが手がかりです。**区別が付かないと、
// 自動で閉じた分まで「対応済み」として実績に数えられます。**
func TestAutoClosedIncidentsAreMarked(t *testing.T) {
	if autoClosedIncidentMark == "" {
		t.Fatal("印が空です")
	}
	src := readSourceOrSkip(t, "stale_incident_closer.go")
	if !strings.Contains(src, "autoClosedIncidentMark") {
		t.Error("**閉じるときに印を書いていません。** 人が閉じたものと" +
			"見分けが付きません")
	}
	if !strings.Contains(src, "resolved_at = COALESCE(resolved_at, NOW())") {
		t.Error("**`resolved_at` を入れていません。** 閉じたのに「いつ" +
			"終わったか」が空になり、MTTR の集計から静かに落ちます")
	}
}

func readSourceOrSkip(t *testing.T, name string) string {
	t.Helper()
	// 注記を落として返す（srcscan）。注記に同じ文字列があっても満たされないように（台帳 P4-22）。
	code, err := srcscan.ReadCode(name)
	if err != nil {
		t.Fatalf("%s を読めません: %v", name, err)
	}
	return code
}
