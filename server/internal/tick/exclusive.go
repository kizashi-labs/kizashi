package tick

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/metrics"
)

// 同じ周期の仕事を、クラスタ全体で 1 つの窓につき 1 回だけ走らせる。
//
// ── 何が起きていたか ───────────────────────────────────────────────
//
// ★★**同じ検知が 3 つのインスタンスで別々に走っていた。** 2026-09-23、
// 検証環境の実測:
//
//	15:42:56  kizashi-detection + kizashi-detection-2  → 2 件
//	15:46:22  kizashi-api                                → 1 件
//	15:57:56  kizashi-detection + kizashi-detection-2  → 2 件
//
// `insider_threat_detector` は `internal/api`（`WireNoncore`）で起動され、
// その `WireNoncore` は api と detection の両方が通る。しかも detection は
// 2 レプリカで動く。同じ 15 分窓を 3 つが走査し、同じ内容のアラートを
// 別々に INSERT していた。
//
// ── なぜ助言ロックでは足りなかったか ────────────────────────────────
//
// 最初の修正 (#1213) は `pg_try_advisory_lock` で同時実行を止めた。
// **半分しか効かなかった。** 2026-09-23 の再実測:
//
//	detection / detection-2  スケジューラ開始 20:52:11（同秒 → 競合して片方が譲る）
//	api                      スケジューラ開始 20:52:16（5 秒あと）
//	検知 1 回の所要           3.34 秒（edr_scheduler_run_duration_seconds_sum）
//
// api が走り出す頃にはロックが空いている。**誰とも競合しないので譲らず、
// 同じ窓をもう一度走査する。** 3 件が 2 件になっただけだった。
//
// 止めたいのは「同時実行」ではなく「**同じ窓を二度走ること**」である。
// なので印を接続の寿命ではなく**時刻**で持つ（`scheduler_leases`）。
//
// ── 同時実行も、これ 1 つで止まる ──────────────────────────────────
//
// `INSERT ... ON CONFLICT DO UPDATE ... WHERE` は競合した側が行ロックを
// 待ち、**更新後の行に対して WHERE を評価し直す**（READ COMMITTED）。
// 先着が ran_at を now() にしているので後着の条件は偽になり、0 行が返る。
// 助言ロックを別に持つ必要はない。
//
// ── 落ちたインスタンスの印は残らない ───────────────────────────────
//
// 印は窓が過ぎれば無効になる。代わりに、**走っている最中に落ちるとその窓は
// 1 回飛ぶ**。周期ワーカーにとっては次の窓で取り戻せる損失で、二重実行
// （＝重複アラート・重複した自動対応）より軽いと判断している。

// leaseSlack は、窓を刻むときに手前へ倒す分。
//
// **窓をちょうど tick 間隔にすると、正しい回まで弾く。** ticker は厳密に
// 15 分ちょうどでは来ないし、前回の走行時間の分だけ後ろにずれる。
// ずれた側が「まだ窓の中だ」と判定されると、その周期は誰も走らない。
//
// 1 割手前に倒す（15 分なら 13 分 30 秒）。こうすると、
//   - 同じ周期の別インスタンス（数秒〜数十秒差）は確実に弾かれ、
//   - 次の周期（15 分後）は確実に通る。
const leaseSlack = 0.9

// 他のインスタンスに譲ったことを、プロセスにつき仕事ごとに 1 回だけ言う。
//
// **毎回言わない。** 3 インスタンスなら 2 つは毎回譲るので、周期ごとに
// 出すとログがそれで埋まる。**かといって一度も言わないと、「走っていない」
// のか「他が走っている」のかが運用から区別できない。**
var skippedOnce sync.Map

func noteSkipped(name string) {
	// ★**譲ったことは毎回数える。** ログは 1 回でよいが、記録は毎回必要である
	// —— これが無いと、毎周期譲るインスタンスの `last_run` が「最後に勝った
	// 時刻」で凍り、8 日後に EDRSchedulerSilentTooLong が鳴って以後永久に
	// 消えない（止まったワーカーと見分けが付かない）。
	//
	// `runs_total` には混ぜない。走っていないものを走ったと数えると、
	// 「登録したのに回っていない」を見る仕組みが潰れる。
	metrics.SchedulerYields.WithLabelValues(name).Inc()
	metrics.SchedulerLastTickTimestamp.WithLabelValues(name).
		Set(float64(time.Now().Unix()))

	if _, loaded := skippedOnce.LoadOrStore(name, true); loaded {
		return
	}
	slog.Info("この仕事は他のインスタンスが実行済みのため、こちらでは走らせません"+
		"（重複を避けるための正常な動作です。以後この仕事では報告しません）",
		"job", name)
}

// undefinedTable は PostgreSQL の「そのテーブルは無い」。
//
// ★**migration を流していない配備では、これで 7 本のワーカーが永久に
// 止まっていました。** `scheduler_leases` は migration 487 で作られるが、
// それを適用するのは `cmd/api` だけ（`RUN_MIGRATIONS=true` のとき）である。
// **`cmd/detection` は migration を流さない。** detection だけを置いた配備
// （または `RUN_MIGRATIONS=false`）では表が存在せず、`claimWindow` が毎回
// 42P01 で失敗する。そして下の「取れたか分からないなら走らせない」に落ちる
// ので、`heartbeat_monitor` `correlation_engine` `risk_action_monitor`
// `anomaly_detector` `insider_threat_detector` `network_anomaly_detector`
// `retro_rule_hunter` が**一度も走らない**。
//
// オフライン警報も相関も自動隔離も出ないのに、プロセスは健全に見える
// （`runs_total` の系列が無いだけで、それは「設定で止めた」と同じ姿）。
const undefinedTable = "42P01"

// missingLeaseTable は「排他の表そのものが無い」かを返す。
//
// **「窓を取れなかった」とも「DB が不調」とも別の事実である。** 前者は
// 次の窓で解ける。後者は待てば直る。これは待っても直らない —— 誰かが
// migration を流すまで、この配備では永久に同じ答えが返る。
func missingLeaseTable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == undefinedTable
}

// 排他できないことを、プロセスにつき仕事ごとに 1 回だけ言う。
// 件数は metrics に出す（ログは周期ごとに出すと埋まる）。
var noLeaseTableOnce sync.Map

func noteNoLeaseTable(name string) {
	metrics.BackgroundFailures.WithLabelValues("scheduler_lease_missing").Inc()
	metrics.BackgroundLastFailureTimestamp.WithLabelValues("scheduler_lease_missing").
		Set(float64(time.Now().Unix()))
	if _, loaded := noLeaseTableOnce.LoadOrStore(name, true); loaded {
		return
	}
	slog.Error("scheduler_leases が無いため排他できません。"+
		"重複を承知でこの仕事は走らせます（走らせないと、この配備では"+
		"この仕事が永久に一度も走りません）。migration 487 を適用してください"+
		"（cmd/api を RUN_MIGRATIONS=true で一度起動する）",
		"job", name, "sqlstate", undefinedTable)
}

// claimWindow は「この窓を自分が取れたか」を返す。
//
// 分けてあるのは、**取れなかったときに何もしないことを検査したい**ため。
func claimWindow(ctx context.Context, pool *pgxpool.Pool, name string, window time.Duration) (bool, error) {
	var got bool
	err := pool.QueryRow(ctx, `
		INSERT INTO scheduler_leases (job, ran_at)
		VALUES ($1, now())
		ON CONFLICT (job) DO UPDATE SET ran_at = now()
		    WHERE scheduler_leases.ran_at <= now() - make_interval(secs => $2)
		RETURNING true`,
		name, window.Seconds()*leaseSlack).Scan(&got)
	if err != nil {
		// 0 行 = 他が走った。**これは失敗ではない。**
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return got, nil
}

// Exclusive は name の仕事を、window ごとに 1 回だけ走らせる。
//
// 取れなければ **何もしない**。取れたときだけ Run に渡すので、metrics の
// 「実行した回数」は**実際に走ったインスタンスの分だけ**増える（譲った側が
// 「成功した」と数えると、走っていないのに健全に見える）。
//
// window にはその仕事の tick 間隔をそのまま渡す（手前に倒すのはこちらの仕事）。
func Exclusive(ctx context.Context, pool *pgxpool.Pool, name string, window time.Duration, fn func(context.Context)) {
	if pool == nil {
		// プールが無い構成では排他できない。**黙って走らせない** ——
		// 排他が効いていないことを知らせたうえで、仕事自体は行う。
		slog.Warn("DB プールが無いため排他できません。重複して走る可能性があります", "job", name)
		Run(ctx, name, fn)
		return
	}

	got, err := claimWindow(ctx, pool, name, window)
	if err != nil {
		// ★**表が無いなら走らせる。** ここを「走らせない」に倒すと、
		// migration を流していない配備でこの仕事が永久に一度も走らない。
		// 排他が無い構成（プールが無いとき）と同じ扱いにする —— 重複は
		// 次の窓で消えるが、「一度も走らない」は誰も気づかない。
		if missingLeaseTable(err) {
			noteNoLeaseTable(name)
			Run(ctx, name, fn)
			return
		}
		// ★**ここで走らせない。** 取れたか分からないまま走ると、
		// 「DB が一時的に不調のときだけ全インスタンスが走る」——
		// つまり**最も混んでいるときに限って重複する**ことになる。
		// **報告先を 1 つに寄せる。** ここは Run の外なので Fail では
		// 回の記録に届かない。件数が残る綴りで出す。
		FailComponent(ctx, "scheduler_lease", err,
			"この窓を取れたか確かめられませんでした。今回は走らせません", "job", name)
		return
	}
	if !got {
		noteSkipped(name)
		return
	}

	Run(ctx, name, fn)
}
