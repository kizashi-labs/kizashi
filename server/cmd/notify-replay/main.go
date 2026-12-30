// Command notify-replay は、過去の notification_history を通知の間引き
// （detection.notifyGate）に通し、チャンネル×日の送信数が実際と比べて
// どれだけ減るかを出す。
//
// **群の切り方を SQL で書き直さず、本番のコードをそのまま通します。**
// 式が少しずれただけで「減るはず」の数字が別物になるからです。SQL が
// やるのは、決まった窓の行を取り出すことだけです。
//
// 窓は固定で渡します（-from / -to, RFC3339）。「直近 7 日」のように実行時刻
// から決めると、同じ見積もりを二度出せません。
//
// DB に直接つなぐ:
//
//	go run ./cmd/notify-replay -db "$DATABASE_URL" \
//	    -from 2026-09-29T00:00:00Z -to 2026-10-06T00:00:00Z
//
// DB に Go を持ち込めないとき（検証EC2）は、SQL を出して psql で CSV にし、
// 手元で再生する:
//
//	go run ./cmd/notify-replay -print-sql -from ... -to ... > replay.sql
//	docker exec -i kizashi-postgres psql -U edr_app -d edrplatform -qAt \
//	    -v ON_ERROR_STOP=1 < replay.sql > replay.csv
//	go run ./cmd/notify-replay -in replay.csv -from ... -to ...
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/edr-platform/server/internal/dedup"
	"github.com/edr-platform/server/internal/detection"
)

// replaySQL は窓の送信を、アラートの列と一緒に取り出す。
//
// $1 は窓の始まりから dedup.TitleWindow 前（群を作るためだけに通す分）、
// $2 は窓の終わり。status='sent' だけを見る —— 失敗した送信は届いていない。
//
// ## 送信とアラートの結び付け
//
// `notification_history.alert_id` は migration 503（#1361, 2026-10-05）で
// 足された列で、**それより前の送信には無い。** 無い行は、件名（Dispatcher は
// アラートの題をそのまま件名に入れる）と、送信の直前 linkWindow 以内に
// 作られたアラートで結び付け、最後の列にどちらで結び付けたかを残す。
//
// 結び付かなかった行は「アラート起因でない送信」として素通りする。
// **全部が素通りすると、何も減らない見積もりが静かに出る**ので、
// 結び付いた割合を必ず出し、0 件なら止める（main の linkReport）。
// `SET app.tenant_id = 'system'` が無いときも同じ形になる（alerts が RLS で 0 行）。
const replaySQL = `SELECT
    COALESCE(h.channel_name, 'unknown'),
    to_char(h.sent_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    COALESCE(a.id::text, ''),
    COALESCE(a.agent_id::text, ''),
    COALESCE(a.title, ''),
    COALESCE(a.source, ''),
    COALESCE(a.mitre_technique, ''),
    COALESCE(a.severity, 0),
    COALESCE(array_to_string(a.event_ids, ' '), ''),
    COALESCE(to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), ''),
    (a.merged_into IS NOT NULL),
    CASE WHEN a.id IS NULL THEN ''
         WHEN h.alert_id IS NOT NULL THEN 'alert_id'
         ELSE 'title_time' END
FROM notification_history h
LEFT JOIN LATERAL (
    SELECT COALESCE(h.alert_id, (
        SELECT x.id FROM alerts x
        WHERE h.alert_id IS NULL
          AND x.title = h.subject
          AND x.created_at <= h.sent_at
          AND x.created_at >  h.sent_at - interval '2 minutes'
        ORDER BY x.created_at DESC
        LIMIT 1)) AS id
) l ON true
LEFT JOIN alerts a ON a.id = l.id
WHERE h.status = 'sent'
  AND h.sent_at >= %s
  AND h.sent_at <  %s
ORDER BY h.sent_at, h.id`

// replayColumns は replaySQL の列の数。
const replayColumns = 12

func main() {
	dbURL := flag.String("db", "", "Postgres URL（-in と排他）")
	in := flag.String("in", "", "-print-sql の結果を psql -At で出した CSV（区切りは |）")
	printSQL := flag.Bool("print-sql", false, "psql に流す SQL を出して終わる")
	fromS := flag.String("from", "", "窓の始まり (RFC3339, 必須)")
	toS := flag.String("to", "", "窓の終わり (RFC3339, 必須, 含まない)")
	asJSON := flag.Bool("json", false, "表ではなく JSON で出す")
	flag.Parse()

	from, err1 := time.Parse(time.RFC3339, *fromS)
	to, err2 := time.Parse(time.RFC3339, *toS)
	if err1 != nil || err2 != nil || !from.Before(to) {
		_, _ = fmt.Fprintln(os.Stderr, "-from と -to を RFC3339 で渡してください（窓は固定。実行時刻から決めない）")
		os.Exit(2)
	}
	warm := from.Add(-dedup.TitleWindow)

	if *printSQL {
		fmt.Println("SET app.tenant_id = 'system';")
		fmt.Println("\\pset fieldsep '|'")
		fmt.Printf(replaySQL+";\n",
			"'"+warm.UTC().Format(time.RFC3339)+"'::timestamptz",
			"'"+to.UTC().Format(time.RFC3339)+"'::timestamptz")
		return
	}

	var sends []detection.NotifyReplaySend
	var err error
	switch {
	case *dbURL != "" && *in == "":
		sends, err = fromDB(context.Background(), *dbURL, warm, to)
	case *in != "" && *dbURL == "":
		var f *os.File
		if f, err = os.Open(*in); err == nil {
			sends, err = fromCSV(f)
			_ = f.Close()
		}
	default:
		_, _ = fmt.Fprintln(os.Stderr, "-db か -in のどちらか一方を渡してください")
		os.Exit(2)
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "読み込みに失敗:", err)
		os.Exit(1)
	}

	cov := coverageOf(sends, from)
	if err := cov.check(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// 続報の時機を 2 通りで再生する。初回の判断は同じで、続報の数だけが違う。
	every5 := detection.ReplayNotifyGateWith(sends, from, false)
	atClose := detection.ReplayNotifyGateWith(sends, from, true)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]interface{}{"every_5m": every5, "at_close": atClose})
		return
	}
	report(os.Stdout, merge(every5, atClose), from, to, len(sends))
	_, _ = fmt.Fprintf(os.Stdout, "\n%s\n", cov)
}

// coverage は、窓の中の送信のうちアラートに結び付いた数。
//
// **見積もりの確かさそのもの**です。結び付かない送信は間引きの対象外として
// 素通りするので、結び付きが少ないほど「減少」は小さく出ます。
type coverage struct {
	total, byAlertID, byTitleTime int
}

func coverageOf(sends []detection.NotifyReplaySend, from time.Time) coverage {
	var c coverage
	for _, s := range sends {
		if s.SentAt.Before(from) {
			continue
		}
		c.total++
		switch s.LinkedBy {
		case "alert_id":
			c.byAlertID++
		case "title_time":
			c.byTitleTime++
		}
	}
	return c
}

// check は、1 件も結び付かなかったときに止める。
//
// 2026-10-06 に実際に起きた: 窓（09-28〜10-04）の送信には alert_id が無く
// （migration 503 は 10-05）、全 901 通が素通りして「減少 0.0%」が出た。
// 同じ窓の 10-01 には dedup が 7 件を統合した事象があるのに、である。
// **結び付かないことと、減らないことは、同じ表になる。**
func (c coverage) check() error {
	if c.total > 0 && c.byAlertID+c.byTitleTime == 0 {
		return fmt.Errorf("窓の送信 %d 件が 1 件もアラートに結び付きませんでした。"+
			"このまま再生すると「減少 0%%」が出ますが、それは見積もりではありません。"+
			"psql に SET app.tenant_id = 'system' が効いているか、alerts が保持期間で消えていないかを確かめてください", c.total)
	}
	return nil
}

func (c coverage) String() string {
	linked := c.byAlertID + c.byTitleTime
	return fmt.Sprintf("アラートに結び付いた送信: %d / %d (%s)  — alert_id %d, 件名と時刻 %d, 結び付かず %d（間引きの対象外として素通り）",
		linked, c.total, pct(linked, c.total), c.byAlertID, c.byTitleTime, c.total-linked)
}

func fromDB(ctx context.Context, url string, warm, to time.Time) ([]detection.NotifyReplaySend, error) {
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, "SET app.tenant_id = 'system'"); err != nil {
		return nil, fmt.Errorf("app.tenant_id を設定できません: %w", err)
	}
	rows, err := conn.Query(ctx, fmt.Sprintf(replaySQL, "$1", "$2"), warm, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []detection.NotifyReplaySend
	for rows.Next() {
		var rec [replayColumns]string
		var sev int
		var merged bool
		if err := rows.Scan(&rec[0], &rec[1], &rec[2], &rec[3], &rec[4], &rec[5], &rec[6],
			&sev, &rec[8], &rec[9], &merged, &rec[11]); err != nil {
			return nil, fmt.Errorf("行を読めません: %w", err)
		}
		rec[7] = strconv.Itoa(sev)
		rec[10] = strconv.FormatBool(merged)
		s, err := parseRecord(rec[:])
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// fromCSV は psql -At の出力（| 区切り、引用なし）を読む。
// 題に | が入ることがあるので、題の列（5 列目）は列数から逆算して切り出す。
func fromCSV(r io.Reader) ([]detection.NotifyReplaySend, error) {
	cr := csv.NewReader(r)
	cr.Comma = '|'
	cr.LazyQuotes = true
	cr.FieldsPerRecord = -1
	var out []detection.NotifyReplaySend
	for line := 1; ; line++ {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%d 行目: %w", line, err)
		}
		if len(rec) == 1 && (rec[0] == "SET" || rec[0] == "") || strings.HasPrefix(rec[0], "Field separator") {
			continue
		}
		if len(rec) > replayColumns { // 題に | が入っていた
			extra := len(rec) - replayColumns
			title := strings.Join(rec[4:5+extra], "|")
			rec = append(append(append([]string{}, rec[:4]...), title), rec[5+extra:]...)
		}
		if len(rec) != replayColumns {
			return nil, fmt.Errorf("%d 行目: 列が %d 本（want %d）。-print-sql を出し直してください", line, len(rec), replayColumns)
		}
		s, err := parseRecord(rec)
		if err != nil {
			return nil, fmt.Errorf("%d 行目: %w", line, err)
		}
		out = append(out, s)
	}
	return out, nil
}

func parseRecord(rec []string) (detection.NotifyReplaySend, error) {
	var s detection.NotifyReplaySend
	var err error
	s.Channel = rec[0]
	if s.SentAt, err = time.Parse(time.RFC3339Nano, rec[1]); err != nil {
		return s, fmt.Errorf("sent_at %q: %w", rec[1], err)
	}
	s.AlertID, s.AgentID, s.Title, s.Source, s.MITRETech = rec[2], rec[3], rec[4], rec[5], rec[6]
	if s.Severity, err = strconv.Atoi(rec[7]); err != nil {
		return s, fmt.Errorf("severity %q: %w", rec[7], err)
	}
	s.EventIDs = strings.Fields(rec[8])
	if rec[9] != "" {
		if s.CreatedAt, err = time.Parse(time.RFC3339Nano, rec[9]); err != nil {
			return s, fmt.Errorf("created_at %q: %w", rec[9], err)
		}
	}
	s.Merged = rec[10] == "t" || rec[10] == "true"
	switch rec[11] {
	case "", "alert_id", "title_time":
	default:
		return s, fmt.Errorf("結び付け方 %q を知りません", rec[11])
	}
	s.LinkedBy = rec[11]
	return s, nil
}

// replayRow は 1 日 × 1 チャンネルの、続報の時機 2 通りを並べた行。
type replayRow struct {
	day, channel                  string
	before, merged, kept          int
	summaries5m, summariesAtClose int
}

func merge(every5, atClose []detection.NotifyReplayDay) []*replayRow {
	rows := map[[2]string]*replayRow{}
	get := func(d detection.NotifyReplayDay) *replayRow {
		k := [2]string{d.Day, d.Channel}
		r, ok := rows[k]
		if !ok {
			r = &replayRow{day: d.Day, channel: d.Channel}
			rows[k] = r
		}
		return r
	}
	// 実際の数と初回は、続報の時機に依らない（同じ判断を通る）。
	for _, d := range every5 {
		r := get(d)
		r.before, r.merged, r.kept, r.summaries5m = d.Before, d.DedupMerged, d.Kept, d.Summaries
	}
	for _, d := range atClose {
		get(d).summariesAtClose = d.Summaries
	}
	out := make([]*replayRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].day != out[j].day {
			return out[i].day < out[j].day
		}
		return out[i].channel < out[j].channel
	})
	return out
}

func report(w io.Writer, rows []*replayRow, from, to time.Time, n int) {
	_, _ = fmt.Fprintf(w, "窓: %s 〜 %s（取り出した送信 %d 行、うち窓の前 %s は群を作るためだけに使用）\n",
		from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339), n, dedup.TitleWindow)
	_, _ = fmt.Fprintf(w, "続報の時機: [5分] 5 分ごと / [窓終] 群の窓が閉じたとき 1 通（最初の通知から最長 %s）。初回はどちらも即時。\n\n",
		dedup.TitleWindow)

	per := map[string]*replayRow{}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "日 (UTC)\tチャンネル\t実際\tうち dedup 統合\t初回\t続報[5分]\t後[5分]\t続報[窓終]\t後[窓終]")
	for _, r := range rows {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", r.day, r.channel, r.before, r.merged,
			r.kept, r.summaries5m, r.kept+r.summaries5m, r.summariesAtClose, r.kept+r.summariesAtClose)
		t := per[r.channel]
		if t == nil {
			t = &replayRow{channel: r.channel}
			per[r.channel] = t
		}
		t.before += r.before
		t.merged += r.merged
		t.kept += r.kept
		t.summaries5m += r.summaries5m
		t.summariesAtClose += r.summariesAtClose
	}
	_ = tw.Flush()

	// 1 日あたりは窓の長さで割る（送信の無かった日も 0 通として数える）。
	windowDays := to.Sub(from).Hours() / 24
	_, _ = fmt.Fprintln(w)
	names := make([]string, 0, len(per))
	for n := range per {
		names = append(names, n)
	}
	sort.Strings(names)
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "チャンネル\t実際\tうち dedup 統合\t後[5分]\t減少[5分]\t後[窓終]\t減少[窓終]\t1 日あたり (実際 → 5分 / 窓終)")
	for _, n := range names {
		t := per[n]
		a5, ac := t.kept+t.summaries5m, t.kept+t.summariesAtClose
		_, _ = fmt.Fprintf(tw, "%s\t%d\t%d (%s)\t%d\t%s\t%d\t%s\t%.1f → %.1f / %.1f\n", n, t.before, t.merged, pct(t.merged, t.before),
			a5, pct(t.before-a5, t.before), ac, pct(t.before-ac, t.before),
			float64(t.before)/windowDays, float64(a5)/windowDays, float64(ac)/windowDays)
	}
	_ = tw.Flush()
}

func pct(n, d int) string {
	if d == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(n)/float64(d))
}
