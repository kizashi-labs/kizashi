// auth_report.go — 認証イベント購読の定期報告の**文面と内訳の決定**。
//
// auth_query.go / auth_parse.go と同じ理由でビルドタグを付けていない。報告を
// 出す側 (auth_collector.go の consumeSubscription) は windows タグ配下にあり、
// Linux の CI から一度もコンパイルもテストもされない。そこに文面の判断を置くと、
// 「真因と案内が食い違っている」という形の欠陥が実機のログを人が読むまで
// 誰にも見えない。実際にそうなった (2026-10-08, ENDPOINT-01)。
//
// syscall を含まないカウンタと分岐だけをここに切り出せば、どのプラットフォームの
// CI でも「イベントが届いているときに監査ポリシを疑わせない」ことを検査できる。

package windows

import "time"

// authSubscribeReportEvery は定期報告の間隔。購読側では drain 失敗ログの
// レート制限にも使う (logOnce)。
//
// 間隔そのものを untagged 側に置いているのは、報告を出すか出さないかの判断
// (authReporter.due) をここで検査できるようにするためである。
const authSubscribeReportEvery = 5 * time.Minute

// authNoEventGrace は「Security ログから 1 件も取得できていません」と言い出す
// までの猶予。**この警告だけに掛かる** (取りこぼしの報告は最初の 5 分から出す)。
//
// 分岐は total.received (起動からの累計) で決めるので、猶予が無いと
// **起動直後の報告が必ずこの形になる**。人が触っていない Windows 端末の
// ログオンは 1 時間に数件しか起きないため、5 分の窓は普通に空である。
//
// 実測 (2026-11-13, WIN-ENDPOINT-02): Security ログの 4624/4672 は 168 時間の
// **168 個すべての時間帯に在り**、直近 1 時間でも 3 件ずつ出ていた。監査ポリシは
// Logon: Success and Failure で正しい。それでも agent.log には 10-12〜11-10 に
// この警告が 40 回出ており、**いずれも再起動の直後に 2〜5 件ずつ、最初の
// イベントが届くと止んでいた**。つまり 40 回とも、正しい設定を疑わせる誤報である。
//
// 1 時間にしたのは authQueryMaxWindow (照会が遡る上限) と同じ長さだから。
// これより長く 1 件も取れていなければ、窓の取り方では説明できない。
const authNoEventGrace = time.Hour

// authReportMode は報告元の収集経路。**文面と、出す条件そのものが変わる。**
//
// 2026-10-08 の計測で分かったことは 2 つある。1 つは購読側の文面が真因と
// 食い違っていたこと。もう 1 つは、**ポーリング側にはそもそも報告が 1 行も
// 無かった**ことである (ENDPOINT-02 の WARN 上位にこの警告が出ないのは健全だから
// ではなく、ポーリング経路が何も言わないからだった)。etwEnabled() は
// EDR_AGENT_ETW による opt-in で既定は false なので、**艦隊の既定はポーリング
// 経路**である。2026-07-26 の「24 時間で認証イベント 0 件」が起きたのも
// こちら側で、しかもそれを報告する口が無い。
type authReportMode int

const (
	// authReportSubscription は EvtSubscribe (push)。
	authReportSubscription authReportMode = iota
	// authReportPolling は 10 秒ごとの EvtQuery。
	authReportPolling
)

// authDrainCounts は 1 回の drain、あるいは一定期間の集計。
//
// **received と filtered を delivered から分けて持つのが要点である。** 以前は
// 「配送」「レンダリング失敗」「パース失敗」の 3 つしか無く、意図的な除外が
// 「パース失敗」に混ざっていた。そのため
//
//	配送 0 / レンダリング失敗 0 / パース失敗 4
//
// という報告が「イベントは取れているのに実装が落としている」とも
// 「そもそも何も来ていない」とも読めてしまい、どちらなのかログからは
// 決められなかった。received を数えれば、その 2 つは別の数字になる。
type authDrainCounts struct {
	// received は EvtNext が実際に手渡したイベント数。**これが 0 かどうかが、
	// 監査ポリシを疑うべきかどうかの判断そのものである。**
	received uint64
	// delivered はパイプラインへ送れたイベント数。
	delivered uint64
	// renderFail は EvtRender が失敗した数 (取りこぼし)。
	renderFail uint64
	// parseFail は XML として壊れていた数。**実装側の欠陥だけがここに入る。**
	parseFail uint64
	// filtered は設計どおり捨てた数 (サービスアカウントのログオン、
	// Kerberoasting に当たらない 4769、扱わない EventID)。失敗ではない。
	filtered uint64
	// duplicate は既に送った記録番号だったので捨てた数 (ポーリング経路のみ。
	// auth_dedup.go)。**これも失敗ではない。** 窓は時刻 lastSeen のイベントを
	// 毎回ふたたび含むので、無人の端末では received の大半がここに入る。
	// 数えないと「取得 N / 配送 0」の N がどの欄にも現れず、読んだ側が
	// 取りこぼしを疑う——この collector の警告が人を誤らせていた形そのもの。
	duplicate uint64
}

func (a *authDrainCounts) add(b authDrainCounts) {
	a.received += b.received
	a.delivered += b.delivered
	a.renderFail += b.renderFail
	a.parseFail += b.parseFail
	a.filtered += b.filtered
	a.duplicate += b.duplicate
}

// authReport は定期報告 1 回分。Warn が false なら何も出さない。
type authReport struct {
	Warn  bool
	Msg   string
	Attrs []any
}

// buildAuthReport は購読の状態から出すべき警告を決める。
//
// interval は直近の報告間隔のみの集計、total は購読開始からの累計。**数字は
// interval を出す** (「経過 5m0s」と書いた隣に累計を並べると、何年前の
// 取りこぼしを見ているのか分からなくなる)。**分岐は total で決める** (一度でも
// 配送できた購読を「1 件も配送されていません」と言ってはならないし、一度でも
// 受け取れた購読の監査ポリシを疑わせてもならない)。
// mode はどちらの収集経路から呼ばれたか。**ポーリング経路では
// 「全件が対象外だった」という情報行を出さない。** ポーリングは艦隊の既定で、
// 無人の Windows 端末ではその行が 5 分ごとに永久に出る——#1461 が直した
// 「読むたびに人を誤らせる警告」を、別の文面で作り直すことになる。
// ポーリング側が鳴らすのは「本当に 1 件も取れていない」と「その期間に
// 取りこぼしがある」の 2 つだけである。
func buildAuthReport(
	mode authReportMode, interval, total authDrainCounts, elapsed, age time.Duration,
) authReport {
	base := []any{"経過", elapsed.String()}

	switch {
	case total.received == 0 && age >= authNoEventGrace:
		// 収集は動いているのに EvtNext/EvtQuery が一度も何も渡していない。
		// **ここだけが監査ポリシを疑うべき状態である。** 購読側ではこの
		// collector が出荷された形 (2026-08-05)、ポーリング側では
		// 2026-07-26 の「24 時間で 0 件」がこの形だった。黙っていてはならない。
		how := "認証イベントを購読中ですが"
		if mode == authReportPolling {
			how = "認証イベントを10秒ごとに照会していますが"
		}
		return authReport{
			Warn: true,
			Msg: how + "、Security ログから 1 件も取得できていません。" +
				"Security ログに 4624/4625 が出ているか、監査ポリシ(Logon: Success and Failure)を" +
				"確認してください。ブルートフォース検知(T1110)はこの入力が無ければ発火しません",
			Attrs: append(base, "起動から", age.Truncate(time.Second).String()),
		}

	case total.received > 0 && total.delivered == 0 && mode == authReportSubscription:
		// **received > 0 を要る条件にしている。** 猶予の中でまだ 1 件も
		// 取得していない購読がここへ落ちると、「取得できていますが」と
		// 事実に反する行が出る (2026-11-13 に試験で捕まえた)。
		// イベントは取得でき、XML も読めている。配送 0 の理由は除外であって、
		// 監査ポリシではない。**無人の端末ではこれが通常の状態である**
		// (だからポーリング経路では出さない。上の mode の注記を参照)
		// (サービスは SYSTEM でログオンするため、人が触らない箱は
		// サービスアカウントの 4624/4634/4672 しか出さない)。ここで
		// auditpol を案内すると、既に動いているポリシを運用者に調べさせる。
		return authReport{
			Warn: true,
			Msg: "認証イベントは取得できていますが、1 件も配送されていません。" +
				"すべて収集対象外(サービスアカウントのログオン等)として除外しました。" +
				"**監査ポリシの問題ではありません**——人が触っていない端末では通常の状態です。" +
				"ブルートフォース検知(T1110)は対象アカウントのログオンが起きるまで発火しません",
			Attrs: append(base,
				"取得", interval.received,
				"対象外として除外", interval.filtered,
				"既に送った重複", interval.duplicate,
				"レンダリング失敗", interval.renderFail,
				"XMLパース失敗", interval.parseFail,
			),
		}

	case interval.renderFail > 0 || interval.parseFail > 0:
		// 取りこぼしは**その期間に起きたときだけ**言う。累計で判定していたため、
		// 一度でも renderFail が立つと以後ずっと毎 5 分警告が出ていた。
		return authReport{
			Warn: true,
			Msg:  "認証イベントの購読で取りこぼしが発生しています",
			Attrs: append(base,
				"取得", interval.received,
				"配送", interval.delivered,
				"レンダリング失敗", interval.renderFail,
				"XMLパース失敗", interval.parseFail,
				"対象外として除外", interval.filtered,
				"既に送った重複", interval.duplicate,
			),
		}
	}

	return authReport{}
}

// authReporter は定期報告の間隔と累計を持つ。
//
// 間隔の判定と interval のリセットを**ここ (untagged) に置いているのは意図で
// ある。** 以前は consumeSubscription の中に書いてあり、ポーリング経路に同じ
// ものを書き足すときに写し違える余地があった。写しが 2 つあれば、片方だけ
// 直った状態が CI からは見えない——auth_collector.go は Linux の CI から
// 一度もコンパイルされないからである。
type authReporter struct {
	mode authReportMode
	last time.Time
	// start は収集を始めた時刻。**last とは別に要る。** 「1 件も取得できて
	// いません」は累計で決めるので、その判断には報告間隔ではなく起動からの
	// 経過を渡す (authNoEventGrace)。
	start    time.Time
	total    authDrainCounts
	interval authDrainCounts
}

func newAuthReporter(mode authReportMode, now time.Time) *authReporter {
	return &authReporter{mode: mode, last: now, start: now}
}

// add は 1 回分の集計を累計と期間の両方に足す。
func (r *authReporter) add(n authDrainCounts) {
	r.total.add(n)
	r.interval.add(n)
}

// due は報告すべき時刻なら authReport を返し、期間の集計を畳む。まだなら
// Warn=false の空を返す (このとき集計は畳まない)。
func (r *authReporter) due(now time.Time) authReport {
	elapsed := now.Sub(r.last)
	if elapsed < authSubscribeReportEvery {
		return authReport{}
	}
	r.last = now
	rep := buildAuthReport(r.mode, r.interval, r.total, elapsed, now.Sub(r.start))
	r.interval = authDrainCounts{}
	return rep
}
