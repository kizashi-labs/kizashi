package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// セキュリティ研修の管理。
//
// **表は migration 155 で 2026 年から在り、読む側も書く側もいませんでした。**
// ハンドラは登録済みで、本体は 501 を返す殻でした —— 404 を数える走査には
// 映らない形です。ここはその 2 表 (`training_programs` /
// `training_enrollments`) だけを見ます。
//
// **画面が持っていて、表に出どころが無いもの:**
//
//	department        どの表にも列がありません（`users` にもありません）
//	phishing_click_rate   ここではなく `training_results.action` 側の話
//
// 前者は落とします。**無い列を「それらしい値」で埋めると、部署別の
// 危険度という、人事上の判断に使われうる数字が作り物になります。**
type TrainingMgmtStore struct {
	pool *pgxpool.Pool
}

func NewTrainingMgmtStore(pool *pgxpool.Pool) *TrainingMgmtStore {
	return &TrainingMgmtStore{pool: pool}
}

// expiringWithin は「有効期限切れ間近」の境目。
const expiringWithin = 30 * 24 * time.Hour

// ErrNoTable は表がまだ無いことを示します。
//
// **「読めなかった」と「作る仕組みが無い」を混ぜないため**に分けています。
// 呼び出し側は前者を 500、後者を 503 にします。
var ErrNoTable = errors.New("表がありません")

type TrainingProgram struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	Description            string   `json:"description"`
	ProgramType            string   `json:"program_type"`
	TargetAudience         []string `json:"target_audience"`
	RequiredForRoles       []string `json:"required_for_roles"`
	DurationHours          float64  `json:"duration_hours"`
	PassingScore           int      `json:"passing_score"`
	CertificationValidDays int      `json:"certification_valid_days"`
	Modules                []string `json:"modules"`
	Enabled                bool     `json:"enabled"`
	CreatedAt              string   `json:"created_at"`
}

type TrainingEnrollment struct {
	ID          string   `json:"id"`
	ProgramID   string   `json:"program_id"`
	ProgramName string   `json:"program_name"`
	UserID      string   `json:"user_id"`
	Username    string   `json:"username"`
	Status      string   `json:"status"`
	Score       *float64 `json:"score"`
	ProgressPct int      `json:"progress_pct"`
	EnrolledAt  string   `json:"enrolled_at"`
	StartedAt   *string  `json:"started_at"`
	CompletedAt *string  `json:"completed_at"`
	ExpiresAt   *string  `json:"expires_at"`
	Attempts    int      `json:"attempts"`
}

// tableExists は共通の `TableIsThere` に委ねます。
//
// **自分で information_schema を引いてはいけません。** 最初そう書いて
// いて、しかも `err == nil && ok` と返していました —— **確認に届かな
// かっただけで「表が無い」と答える**形です。そうすると DB 障害が
// 「その機能は未設定です」に化けます（`table_probe_test.go` が数えて
// いるのはこの型で、実測で 200 の空を返した例があります）。
//
// `TableIsThere` は確認に失敗したとき true を返します。本物のクエリに
// 答えさせ、表が本当に無ければ 42P01 で見分けます。
func (s *TrainingMgmtStore) tableExists(ctx context.Context, name string) bool {
	return TableIsThere(ctx, s.pool, name)
}

// noSuchTable は 42P01（テーブルが無い）かどうかを見ます。
//
// **確認ではなく本物のクエリの答えで判断します。** これが「表が無い」の
// 唯一の証拠です。
func noSuchTable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42P01"
}

// wrapRead は読み取りの失敗を、呼び出し側が区別できる形にします。
func wrapRead(what string, err error) error {
	if noSuchTable(err) {
		return ErrNoTable
	}
	return fmt.Errorf("%sを読めません: %w", what, err)
}

// ListPrograms returns every program, newest first.
func (s *TrainingMgmtStore) ListPrograms(ctx context.Context) ([]TrainingProgram, error) {
	if !s.tableExists(ctx, "training_programs") {
		return nil, ErrNoTable
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, name, COALESCE(description,''), program_type,
		       COALESCE(target_audience,'{}'), COALESCE(required_for_roles,'{}'),
		       COALESCE(duration_hours,0), COALESCE(passing_score,0),
		       COALESCE(certification_valid_days,0), COALESCE(modules,'[]'::jsonb),
		       COALESCE(enabled,true), created_at
		FROM training_programs ORDER BY created_at DESC`)
	if err != nil {
		return nil, wrapRead("研修プログラム", err)
	}
	defer rows.Close()

	out := []TrainingProgram{}
	for rows.Next() {
		var p TrainingProgram
		var modules []byte
		var created time.Time
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.ProgramType,
			&p.TargetAudience, &p.RequiredForRoles, &p.DurationHours, &p.PassingScore,
			&p.CertificationValidDays, &modules, &p.Enabled, &created); err != nil {
			return nil, fmt.Errorf("研修プログラムの行を読めません: %w", err)
		}
		p.Modules = moduleNames(modules)
		p.CreatedAt = created.Format(time.RFC3339)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("研修プログラムを読み切れません: %w", err)
	}
	return out, nil
}

// moduleNames turns the `modules` JSONB into plain names.
//
// **中身の形は決まっていません。** 文字列の配列のことも、`{"name": …}` の
// 配列のこともあります。読めないときは空にします —— **索引の数字を名前の
// 代わりに出すと、「モジュール 1」という存在しない名前ができます。**
func moduleNames(raw []byte) []string {
	out := []string{}
	if len(raw) == 0 {
		return out
	}
	var asStrings []string
	if err := json.Unmarshal(raw, &asStrings); err == nil {
		return asStrings
	}
	var asObjects []struct {
		Name  string `json:"name"`
		Title string `json:"title"`
	}
	if err := json.Unmarshal(raw, &asObjects); err == nil {
		for _, o := range asObjects {
			if n := o.Name; n != "" {
				out = append(out, n)
			} else if o.Title != "" {
				out = append(out, o.Title)
			}
		}
	}
	return out
}

// CreateProgram inserts one program and returns it.
func (s *TrainingMgmtStore) CreateProgram(ctx context.Context, p TrainingProgram) (TrainingProgram, error) {
	if !s.tableExists(ctx, "training_programs") {
		return TrainingProgram{}, ErrNoTable
	}
	mods, err := json.Marshal(p.Modules)
	if err != nil {
		return TrainingProgram{}, fmt.Errorf("モジュールを組み立てられません: %w", err)
	}
	var id string
	err = s.pool.QueryRow(ctx, `
		INSERT INTO training_programs
		  (name, description, program_type, target_audience, required_for_roles,
		   duration_hours, passing_score, certification_valid_days, modules, enabled)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10)
		RETURNING id::text`,
		p.Name, p.Description, p.ProgramType, p.TargetAudience, p.RequiredForRoles,
		p.DurationHours, p.PassingScore, p.CertificationValidDays, mods, p.Enabled,
	).Scan(&id)
	if err != nil {
		return TrainingProgram{}, wrapRead("研修プログラム", err)
	}
	p.ID = id
	return p, nil
}

// SetProgramEnabled flips one program on or off.
//
// **1 文の UPDATE にしてあります。** 読んでから書くと、同時に押された
// ぶんの意思が片方消えます。
func (s *TrainingMgmtStore) SetProgramEnabled(ctx context.Context, id string, enabled bool) (bool, error) {
	if !s.tableExists(ctx, "training_programs") {
		return false, ErrNoTable
	}
	var got bool
	err := s.pool.QueryRow(ctx,
		`UPDATE training_programs SET enabled = $2, updated_at = NOW()
		 WHERE id = $1::uuid RETURNING enabled`, id, enabled).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, pgx.ErrNoRows
	}
	if err != nil {
		return false, wrapRead("研修プログラム", err)
	}
	return got, nil
}

// ListEnrollments returns enrollments joined to their program name.
func (s *TrainingMgmtStore) ListEnrollments(ctx context.Context) ([]TrainingEnrollment, error) {
	if !s.tableExists(ctx, "training_enrollments") {
		return nil, ErrNoTable
	}
	rows, err := s.pool.Query(ctx, `
		SELECT e.id::text, COALESCE(e.program_id::text,''), COALESCE(p.name,''),
		       e.user_id, COALESCE(e.username,''), e.status, e.score,
		       COALESCE(e.progress_pct,0), e.enrolled_at, e.started_at,
		       e.completed_at, e.expires_at, COALESCE(e.attempts,0)
		FROM training_enrollments e
		LEFT JOIN training_programs p ON p.id = e.program_id
		ORDER BY e.enrolled_at DESC`)
	if err != nil {
		return nil, wrapRead("受講状況", err)
	}
	defer rows.Close()

	out := []TrainingEnrollment{}
	for rows.Next() {
		var e TrainingEnrollment
		var enrolled time.Time
		var started, completed, expires *time.Time
		if err := rows.Scan(&e.ID, &e.ProgramID, &e.ProgramName, &e.UserID, &e.Username,
			&e.Status, &e.Score, &e.ProgressPct, &enrolled, &started, &completed,
			&expires, &e.Attempts); err != nil {
			return nil, fmt.Errorf("受講状況の行を読めません: %w", err)
		}
		e.EnrolledAt = enrolled.Format(time.RFC3339)
		e.StartedAt = rfc3339OrNil(started)
		e.CompletedAt = rfc3339OrNil(completed)
		e.ExpiresAt = rfc3339OrNil(expires)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("受講状況を読み切れません: %w", err)
	}
	return out, nil
}

func rfc3339OrNil(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.Format(time.RFC3339)
	return &s
}

// Enroll registers one user on one program.
func (s *TrainingMgmtStore) Enroll(ctx context.Context, programID, userID, username string) (string, error) {
	if !s.tableExists(ctx, "training_enrollments") {
		return "", ErrNoTable
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO training_enrollments (program_id, user_id, username, status)
		VALUES ($1::uuid, $2, $3, 'enrolled') RETURNING id::text`,
		programID, userID, username).Scan(&id)
	if err != nil {
		return "", wrapRead("受講登録", err)
	}
	return id, nil
}

// ── 集計 ────────────────────────────────────────────────────────────────

// CourseStat is one program with what its enrollments actually say.
type CourseStat struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	ProgramType    string   `json:"program_type"`
	DurationMin    int      `json:"duration_min"`
	PassingScore   int      `json:"passing_score"`
	Enrolled       int      `json:"enrolled"`
	Completed      int      `json:"completed"`
	CompletionRate float64  `json:"completion_rate"`
	PassRate       float64  `json:"pass_rate"`
	AvgScore       float64  `json:"avg_score"`
	Scored         int      `json:"scored"`
	ScoreBuckets   [5]int   `json:"score_buckets"`
	FailedUsers    []string `json:"failed_users"`
	MonthlyLabels  []string `json:"monthly_labels"`
	Monthly        []int    `json:"monthly_completions"`
	LastActivity   *string  `json:"last_activity"`
}

// CourseStats aggregates per program.
//
// **割合は、分母が 0 のときに 0 を返します。** 「受講者がいない」と
// 「全員が落ちた」は同じ 0% に見えるので、`enrolled` / `scored` を
// 一緒に返して画面が見分けられるようにしています。
func (s *TrainingMgmtStore) CourseStats(ctx context.Context) ([]CourseStat, error) {
	programs, err := s.ListPrograms(ctx)
	if err != nil {
		return nil, err
	}
	enrollments, err := s.ListEnrollments(ctx)
	if err != nil {
		return nil, err
	}

	labels, months := lastSixMonths(time.Now())

	byProgram := map[string][]TrainingEnrollment{}
	for _, e := range enrollments {
		byProgram[e.ProgramID] = append(byProgram[e.ProgramID], e)
	}

	out := make([]CourseStat, 0, len(programs))
	for _, p := range programs {
		st := CourseStat{
			ID:            p.ID,
			Name:          p.Name,
			ProgramType:   p.ProgramType,
			DurationMin:   int(p.DurationHours * 60),
			PassingScore:  p.PassingScore,
			FailedUsers:   []string{},
			MonthlyLabels: labels,
			Monthly:       make([]int, len(months)),
		}
		var scoreSum float64
		var latest *time.Time
		for _, e := range byProgram[p.ID] {
			st.Enrolled++
			if e.Status == "completed" {
				st.Completed++
			}
			if e.Status == "failed" && e.Username != "" {
				st.FailedUsers = append(st.FailedUsers, e.Username)
			}
			if e.Score != nil {
				st.Scored++
				scoreSum += *e.Score
				st.ScoreBuckets[bucketOf(*e.Score)]++
			}
			if e.CompletedAt != nil {
				if t, err := time.Parse(time.RFC3339, *e.CompletedAt); err == nil {
					if i := monthIndex(months, t); i >= 0 {
						st.Monthly[i]++
					}
					if latest == nil || t.After(*latest) {
						latest = &t
					}
				}
			}
		}
		if st.Enrolled > 0 {
			st.CompletionRate = round1(float64(st.Completed) * 100 / float64(st.Enrolled))
		}
		if st.Scored > 0 {
			st.AvgScore = round1(scoreSum / float64(st.Scored))
			passed := 0
			for _, e := range byProgram[p.ID] {
				if e.Score != nil && int(*e.Score) >= p.PassingScore {
					passed++
				}
			}
			st.PassRate = round1(float64(passed) * 100 / float64(st.Scored))
		}
		st.LastActivity = rfc3339OrNil(latest)
		out = append(out, st)
	}
	return out, nil
}

// UserStat is one learner, from enrollments only.
//
// **`department` はありません。** どの表にも列が無く、`users` にも
// ありません。部署別の危険度は出せません。
type UserStat struct {
	UserID           string  `json:"user_id"`
	Username         string  `json:"username"`
	CoursesTotal     int     `json:"courses_total"`
	CoursesCompleted int     `json:"courses_completed"`
	AvgScore         float64 `json:"avg_score"`
	Scored           int     `json:"scored"`
	LastActivity     *string `json:"last_activity"`
}

// UserStats aggregates per learner.
func (s *TrainingMgmtStore) UserStats(ctx context.Context) ([]UserStat, error) {
	enrollments, err := s.ListEnrollments(ctx)
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	out := []UserStat{}
	sums := map[string]float64{}
	latest := map[string]time.Time{}

	for _, e := range enrollments {
		i, ok := idx[e.UserID]
		if !ok {
			i = len(out)
			idx[e.UserID] = i
			out = append(out, UserStat{UserID: e.UserID, Username: e.Username})
		}
		out[i].CoursesTotal++
		if e.Status == "completed" {
			out[i].CoursesCompleted++
		}
		if e.Score != nil {
			out[i].Scored++
			sums[e.UserID] += *e.Score
		}
		if e.CompletedAt != nil {
			if t, err := time.Parse(time.RFC3339, *e.CompletedAt); err == nil {
				if cur, ok := latest[e.UserID]; !ok || t.After(cur) {
					latest[e.UserID] = t
				}
			}
		}
	}
	for i := range out {
		if out[i].Scored > 0 {
			out[i].AvgScore = round1(sums[out[i].UserID] / float64(out[i].Scored))
		}
		if t, ok := latest[out[i].UserID]; ok {
			out[i].LastActivity = rfc3339OrNil(&t)
		}
	}
	return out, nil
}

// ExpiringCert is one certification about to lapse.
type ExpiringCert struct {
	Username  string `json:"username"`
	Program   string `json:"program_name"`
	ExpiresAt string `json:"expires_at"`
	Days      int    `json:"days"`
}

// MgmtStats is the summary strip.
type MgmtStats struct {
	Programs       int            `json:"programs"`
	Learners       int            `json:"learners"`
	Enrollments    int            `json:"enrollments"`
	Completed      int            `json:"completed"`
	CompletionRate float64        `json:"completion_rate"`
	AvgScore       float64        `json:"avg_score"`
	Scored         int            `json:"scored"`
	ExpiringSoon   []ExpiringCert `json:"expiring_soon"`
	MonthlyLabels  []string       `json:"monthly_labels"`
	Monthly        []int          `json:"monthly_completions"`
}

// Stats summarises everything the management screen shows.
func (s *TrainingMgmtStore) Stats(ctx context.Context) (MgmtStats, error) {
	programs, err := s.ListPrograms(ctx)
	if err != nil {
		return MgmtStats{}, err
	}
	enrollments, err := s.ListEnrollments(ctx)
	if err != nil {
		return MgmtStats{}, err
	}

	now := time.Now()
	labels, months := lastSixMonths(now)
	st := MgmtStats{
		Programs:      len(programs),
		Enrollments:   len(enrollments),
		ExpiringSoon:  []ExpiringCert{},
		MonthlyLabels: labels,
		Monthly:       make([]int, len(months)),
	}
	learners := map[string]struct{}{}
	var sum float64
	for _, e := range enrollments {
		learners[e.UserID] = struct{}{}
		if e.Status == "completed" {
			st.Completed++
		}
		if e.Score != nil {
			st.Scored++
			sum += *e.Score
		}
		if e.CompletedAt != nil {
			if t, err := time.Parse(time.RFC3339, *e.CompletedAt); err == nil {
				if i := monthIndex(months, t); i >= 0 {
					st.Monthly[i]++
				}
			}
		}
		if e.ExpiresAt != nil {
			if t, err := time.Parse(time.RFC3339, *e.ExpiresAt); err == nil {
				d := t.Sub(now)
				if d > 0 && d <= expiringWithin {
					st.ExpiringSoon = append(st.ExpiringSoon, ExpiringCert{
						Username:  e.Username,
						Program:   e.ProgramName,
						ExpiresAt: t.Format(time.RFC3339),
						Days:      int(d.Hours() / 24),
					})
				}
			}
		}
	}
	st.Learners = len(learners)
	if st.Enrollments > 0 {
		st.CompletionRate = round1(float64(st.Completed) * 100 / float64(st.Enrollments))
	}
	if st.Scored > 0 {
		st.AvgScore = round1(sum / float64(st.Scored))
	}
	return st, nil
}

// ── 小物 ────────────────────────────────────────────────────────────────

// lastSixMonths returns display labels and the month starts they stand for.
//
// **月は「いま」から数えます。** 画面には `11月…4月` が固定で書いて
// ありました。いつ開いても同じ 6 か月が出ます。
func lastSixMonths(now time.Time) ([]string, []time.Time) {
	labels := make([]string, 0, 6)
	starts := make([]time.Time, 0, 6)
	y, m, _ := now.Date()
	first := time.Date(y, m, 1, 0, 0, 0, 0, now.Location())
	for i := 5; i >= 0; i-- {
		t := first.AddDate(0, -i, 0)
		starts = append(starts, t)
		labels = append(labels, fmt.Sprintf("%d月", int(t.Month())))
	}
	return labels, starts
}

func monthIndex(months []time.Time, t time.Time) int {
	for i, m := range months {
		if t.Year() == m.Year() && t.Month() == m.Month() {
			return i
		}
	}
	return -1
}

// bucketOf places a score in one of 5 bands (0-20, 21-40, …, 81-100).
func bucketOf(score float64) int {
	switch {
	case score <= 20:
		return 0
	case score <= 40:
		return 1
	case score <= 60:
		return 2
	case score <= 80:
		return 3
	default:
		return 4
	}
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
