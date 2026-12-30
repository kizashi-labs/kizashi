package wdrevive

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/killattr"
)

// fake builds a Reviver whose platform hooks are replaced, so the decision logic
// is exercised on any OS. **Windows でしか動かない部分と、判断の部分を分けて
// あるのはこのため** —— 判断を Windows に閉じ込めると、CI（Linux）では
// 1 行も踏めない。
func fake(t *testing.T, waitErr error, startErrs ...error) (*Reviver, *[]string, *int) {
	t.Helper()
	var reports []string
	starts := 0
	r := &Reviver{
		pid:  4242,
		name: "EDRWatchdog",
		report: func(target int, detail string) {
			reports = append(reports, detail)
		},
		waitExit: func(context.Context, int) error { return waitErr },
		start: func(string) error {
			i := starts
			starts++
			if i < len(startErrs) {
				return startErrs[i]
			}
			return nil
		},
		sleep: func(context.Context, time.Duration) {},
	}
	return r, &reports, &starts
}

// ★ **順序を見る。** 有無だけを見ていたのが 2026-09-24 の見落としだった。
//
// 実機では復帰に成功したのに `EDR Watchdog Missing` が DB に 1 件も入らな
// かった。起こした新しいウォッチドッグが、監督ループに入る前に孤児
// （＝報告しようとしている当のエージェント）を約 100ms で止めるためである
// (#1190)。**「報告はある」では足りず、「起こす前に終わっている」が要る。**
func TestReportsBeforeAttemptingRevival(t *testing.T) {
	var order []string
	r := &Reviver{
		pid:      4242,
		name:     "EDRWatchdog",
		report:   func(int, string) { order = append(order, "report") },
		waitExit: func(context.Context, int) error { return nil },
		start:    func(string) error { order = append(order, "start"); return nil },
		sleep:    func(context.Context, time.Duration) {},
	}
	r.Run(context.Background())

	if len(order) < 2 {
		t.Fatalf("報告と起動の両方が要る: %v", order)
	}
	if order[0] != "report" {
		t.Fatalf("**起こす前に報告し終えていません**。この順序だと、"+
			"起こした側に殺されて送信が間に合わない: %v", order)
	}
}

func TestRevivesOnDeath(t *testing.T) {
	r, reports, starts := fake(t, nil)
	r.Run(context.Background())

	if *starts != 1 {
		t.Fatalf("StartService の呼び出しは 1 回のはず: %d", *starts)
	}
	if len(*reports) != 1 {
		t.Fatalf("所見は 1 件のはず（成功時に 2 件目を出すと、1 回の kill が"+
			"2 件のアラートになる）: %v", *reports)
	}
}

// **復帰したことは、報せない理由にならない。**
//
// 改ざん監視は 5 分周期なので、2 秒で起こし直すと watchdog_missing は一度も
// 鳴らない (#1234)。速く直すほど攻撃が見えなくなる、という取り違えをここで
// 止める。
func TestReportsEvenWhenRevivalSucceeds(t *testing.T) {
	r, reports, _ := fake(t, nil)
	r.Run(context.Background())

	if len(*reports) == 0 {
		t.Fatal("復帰に成功しても所見は要る。黙ると攻撃が見えなくなる")
	}
}

// 起こせなかったときこそ報せる。ここで黙ると、監督者の居ない端末が
// 「静かな正常」に見える。
func TestReportsWhenRevivalFails(t *testing.T) {
	boom := errors.New("サービスがありません")
	r, reports, starts := fake(t, nil, boom, boom, boom)
	r.Run(context.Background())

	if *starts != maxAttempts {
		t.Errorf("上限まで試すはず: %d 回 (上限 %d)", *starts, maxAttempts)
	}
	// 1 件目は「落とされた」、2 件目は「戻せなかった」。別の事実なので分ける。
	if len(*reports) != 2 {
		t.Fatalf("落とされた旨と、戻せなかった旨の 2 件が要る: %v", *reports)
	}
	if !strings.Contains((*reports)[1], "起こし直せませんでした") {
		t.Errorf("2 件目が諦めの報告になっていません: %s", (*reports)[1])
	}
}

// 2 回目で通るなら、そこで止まる。上限まで叩き続けない。
func TestStopsOnFirstSuccess(t *testing.T) {
	r, reports, starts := fake(t, nil, errors.New("一時的な失敗"))
	r.Run(context.Background())

	if *starts != 2 {
		t.Errorf("成功した時点で止まるはず: %d 回", *starts)
	}
	if len(*reports) != 1 {
		t.Errorf("報告は 1 件だけのはず: %v", *reports)
	}
}

// **こちらが停止中なら起こさない。**
//
// Stop-Service の経路ではウォッチドッグが先にエージェントへ終了シグナルを
// 送るので、正常な停止でここへ来ることはない。来たとしても、停止中に
// 監督者を起こし直すのは運用者の意図に逆らう。
func TestDoesNotReviveWhileShuttingDown(t *testing.T) {
	r, reports, starts := fake(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.Run(ctx)

	if *starts != 0 {
		t.Errorf("停止中は起こさないはず: %d 回", *starts)
	}
	if len(*reports) != 0 {
		t.Errorf("停止中は報告もしないはず: %v", *reports)
	}
}

// **待てないことを「死んだ」と読まない。**
//
// ハンドルを開けないのは権限やハンドル枯渇でも起きる。そこで復帰に踏み切ると、
// 生きている監督者へ向けて StartService を撃つことになる。
func TestDoesNotReviveWhenWaitFails(t *testing.T) {
	r, reports, starts := fake(t, errors.New("ハンドルを開けません"))
	r.Run(context.Background())

	if *starts != 0 {
		t.Errorf("待てなかったときは起こさないはず: %d 回", *starts)
	}
	if len(*reports) != 0 {
		t.Errorf("待てなかったときは報告もしないはず: %v", *reports)
	}
}

// 対応していないプラットフォームでは静かに降りる。警告も所見も出さない。
func TestUnsupportedPlatformIsSilent(t *testing.T) {
	r, reports, starts := fake(t, ErrUnsupported)
	r.Run(context.Background())

	if *starts != 0 || len(*reports) != 0 {
		t.Errorf("非対応では何もしないはず: starts=%d reports=%v", *starts, *reports)
	}
}

// 監督者が居ない起動（コンテナ・開発）では nil を返し、呼び出し側が分岐せずに
// 済むようにする。**居ない相手を発明してサービスを起こさない。**
func TestNewReturnsNilWithoutWatchdog(t *testing.T) {
	for _, pid := range []int{0, -1} {
		if got := New(pid, func(int, string) {}); got != nil {
			t.Errorf("pid %d では nil のはず", pid)
		}
	}
	if got := New(123, nil); got != nil {
		t.Error("report が nil なら nil のはず")
	}
}

// nil の Reviver は何もしない。呼び出し側に nil 検査を書かせない。
func TestNilReviverIsSafe(t *testing.T) {
	var r *Reviver
	r.Run(context.Background()) // panic しなければよい
}

// サービス名は環境変数で上書きできる。名前を変えて入れた端末のため。
func TestServiceNameOverride(t *testing.T) {
	t.Setenv(ServiceNameEnv, "MyWatchdog")
	r := New(1, func(int, string) {})
	if r.name != "MyWatchdog" {
		t.Errorf("環境変数の上書きが効いていません: %s", r.name)
	}
}

func TestServiceNameDefault(t *testing.T) {
	t.Setenv(ServiceNameEnv, "")
	r := New(1, func(int, string) {})
	if r.name != ServiceName {
		t.Errorf("既定のサービス名が使われていません: %s", r.name)
	}
}

// ★ **殺した者が分かっていれば、所見に載る。**
//
// 2026-09-24 の嵐（約 6 秒周期で外から殺され続けた）では、誰が撃ったかが
// どこにも残っていなかった。監査（EDR_AGENT_KILL_AUDIT）が記録していれば、
// SOC が見る `EDR Watchdog Missing` の reason でそのまま分かる。
func TestReportNamesKillerWhenKnown(t *testing.T) {
	r, reports, _ := fake(t, nil)
	r.killer = func(_ context.Context, pid int) (killattr.Killer, bool) {
		if pid != 4242 {
			t.Errorf("殺した者を、死んだウォッチドッグ以外の PID で引いています: %d", pid)
		}
		return killattr.Killer{PID: 6100, Image: `C:\Windows\System32\taskkill.exe`, At: time.Now()}, true
	}
	r.Run(context.Background())

	if len(*reports) != 1 {
		t.Fatalf("所見は 1 件のはず: %v", *reports)
	}
	got := (*reports)[0]
	for _, want := range []string{"6100", "taskkill.exe", "終了を試みた"} {
		if !strings.Contains(got, want) {
			t.Errorf("所見に殺した者 (%s) が載っていません: %q", want, got)
		}
	}
}

// 分からないときは何も書かない。**分からないことは「誰も殺していない」ではない。**
func TestReportSaysNothingWhenKillerUnknown(t *testing.T) {
	r, reports, _ := fake(t, nil)
	r.killer = func(context.Context, int) (killattr.Killer, bool) { return killattr.Killer{}, false }
	r.Run(context.Background())

	if len(*reports) != 1 {
		t.Fatalf("所見は 1 件のはず: %v", *reports)
	}
	if strings.Contains((*reports)[0], "終了させた") {
		t.Errorf("分からない殺した者を書いています: %q", (*reports)[0])
	}
}

// 殺した者を引いても、報告は起こす前のまま。
func TestKillerLookupKeepsReportBeforeStart(t *testing.T) {
	var order []string
	r := &Reviver{
		pid:      4242,
		name:     "EDRWatchdog",
		report:   func(int, string) { order = append(order, "report") },
		waitExit: func(context.Context, int) error { return nil },
		start:    func(string) error { order = append(order, "start"); return nil },
		killer: func(context.Context, int) (killattr.Killer, bool) {
			order = append(order, "killer")
			return killattr.Killer{PID: 1, At: time.Now()}, true
		},
		sleep: func(context.Context, time.Duration) {},
	}
	r.Run(context.Background())
	if strings.Join(order, ",") != "killer,report,start" {
		t.Fatalf("順序 = %v, want [killer report start]", order)
	}
}

// ★ **生存期間より前の記録は、このウォッチドッグのものではない。**
// PID は再利用されるので、起動前の記録は別のプロセスについてのものでありうる。
// それを「終了を試みたプロセス」として報告すると、無実のプロセスを名指しする。
func TestReportIgnoresKillRecordFromBeforeWatchdogStarted(t *testing.T) {
	started := time.Date(2026, 9, 24, 23, 19, 50, 0, time.UTC)
	r, reports, _ := fake(t, nil)
	r.startTime = func(int) (time.Time, error) { return started, nil }
	r.now = func() time.Time { return started.Add(5 * time.Second) }
	r.killer = func(context.Context, int) (killattr.Killer, bool) {
		return killattr.Killer{PID: 777, Image: "old.exe", At: started.Add(-2 * time.Minute)}, true
	}
	r.Run(context.Background())

	if len(*reports) != 1 {
		t.Fatalf("所見は 1 件のはず: %v", *reports)
	}
	if strings.Contains((*reports)[0], "777") {
		t.Errorf("ウォッチドッグ起動前の記録を撃ち手として報告しています: %q", (*reports)[0])
	}
}

// 生存期間内の記録は載る（上の検査が「全部捨てる」変異で通らないように）。
func TestReportUsesKillRecordWithinLifetime(t *testing.T) {
	started := time.Date(2026, 9, 24, 23, 19, 50, 0, time.UTC)
	r, reports, _ := fake(t, nil)
	r.startTime = func(int) (time.Time, error) { return started, nil }
	r.now = func() time.Time { return started.Add(5 * time.Second) }
	r.killer = func(context.Context, int) (killattr.Killer, bool) {
		return killattr.Killer{PID: 888, Image: "taskkill.exe", At: started.Add(4 * time.Second)}, true
	}
	r.Run(context.Background())

	if len(*reports) != 1 || !strings.Contains((*reports)[0], "888") {
		t.Errorf("生存期間内の撃ち手が載っていません: %v", *reports)
	}
}
