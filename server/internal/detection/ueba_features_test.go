package detection

import (
	"os"
	"regexp"
	"sort"
	"testing"
	"time"
)

// day は「epoch からの日数 d、時刻 h 時」の time.Time を返す。
func day(d, h int) time.Time {
	return time.Unix(int64(d)*86400+int64(h)*3600, 0).UTC()
}

// 学習期間中は一切判定しない。
//
// 元実装は StatAnomalyDetector のサンプル3件から判定を始め、分散が0のときは
// z=5.0 を返していたので、4件目で critical が出た。しかもベースラインは
// 再起動のたびに空に戻っていたので、この初期状態が繰り返し訪れていた。
func TestHourProfileDoesNotJudgeDuringLearning(t *testing.T) {
	var p hourProfile
	for d := 0; d < uebaHourMinLearningDays; d++ {
		if v := p.observe(day(d, 9)); v.Judged {
			t.Fatalf("%d 日目で判定してしまいました。学習期間は %d 日", d, uebaHourMinLearningDays)
		}
	}
	// 学習期間を満たした直後の、まったく別の時間帯。
	if v := p.observe(day(uebaHourMinLearningDays, 3)); !v.Judged || !v.IsAnomaly {
		t.Fatalf("学習後の未知の時間帯が異常になりません: %+v", v)
	}
}

// 同じ (時間帯, 日) は1日1回しか数えず、2件目以降は判定もしない。
//
// **ここが生成量を決めている。** 元実装はイベント1件ごとに1サンプルで、
// 検証環境では2日で 533,452 件のプロセスイベントがそのまま
// 533,452 サンプルになっていた。
func TestHourProfileFoldsRepeatsWithinTheSameHour(t *testing.T) {
	var p hourProfile
	for d := 0; d < 30; d++ {
		for i := 0; i < 500; i++ { // 同じ時間帯に 500 件
			p.observe(day(d, 9))
		}
	}
	if p.days[9] != 30 {
		t.Errorf("9時台の活動日数 = %d、want 30 (1日1回に畳めていない)", p.days[9])
	}
	if p.totalDays != 30 {
		t.Errorf("観測日数 = %d、want 30", p.totalDays)
	}

	judged := 0
	for i := 0; i < 500; i++ {
		if p.observe(day(30, 3)).Judged {
			judged++
		}
	}
	if judged != 1 {
		t.Errorf("同じ時間帯の 500 件で判定 %d 回、want 1", judged)
	}
}

// 23時 ⇄ 0時 は隣同士。周期量を線形の z-score で扱っていたことが
// exec_hour ノイズの根因なので、折り返しが正常判定になることを固定する。
func TestHourProfileIsCircularAcrossMidnight(t *testing.T) {
	var p hourProfile
	for d := 0; d < 30; d++ {
		p.observe(day(d, 23)) // 毎晩 23 時にだけ活動する端末
	}
	// 0時は「一度も観測していない」が、23時の隣なので異常にしない。
	v := p.observe(day(30, 0))
	if !v.Judged {
		t.Fatal("判定されませんでした")
	}
	if v.IsAnomaly {
		t.Errorf("23時常習の利用者の0時が異常判定されました (share=%.3f)。"+
			"24ビンが円環として扱われていません", v.Share)
	}
	// 一方、真に離れた 11 時は異常。
	if v := p.observe(day(31, 11)); !v.IsAnomaly {
		t.Errorf("23時常習の利用者の11時が異常になりません: %+v", v)
	}
}

// 常習の時間帯は、何日経っても異常にならない。
func TestHourProfileHabitualHourIsNeverAnomalous(t *testing.T) {
	var p hourProfile
	for d := 0; d < 90; d++ {
		if v := p.observe(day(d, 14)); v.IsAnomaly {
			t.Fatalf("%d 日目に常習時間帯が異常判定されました: %+v", d, v)
		}
	}
}

// スコアは 0–10 に収まる。
//
// insider-threat のリスクスコアは ueba_anomalies の行を集計するので、
// 1件が 253.76 (実測の z 最大) を叩き出すと総和が即座に意味を失う。
func TestHourVerdictScoreIsBounded(t *testing.T) {
	var p hourProfile
	for d := 0; d < 60; d++ {
		p.observe(day(d, 9))
		p.observe(day(d, 10))
	}
	for h := 0; h < 24; h++ {
		v := p.observe(day(60+h, h))
		if v.Score < 0 || v.Score > 10 {
			t.Errorf("%d 時のスコア %v が 0–10 の外", h, v.Score)
		}
	}
}

// countWindow は窓が閉じたときに「その窓の件数」を返す。定数1ではない。
//
// 元実装は常に 1 を渡していたので mean=1 / stddev=0 になり、
// CheckAnomaly の分岐がどちらも成立せず z は恒久的に 0 だった。
// つまり process_exec_count などは構造上1件も異常になり得なかった。
func TestCountWindowEmitsRealCounts(t *testing.T) {
	var w countWindow
	base := time.Unix(1_700_000_000, 0)

	// 1分目に 7 件。窓の中では何も吐かない。
	for i := 0; i < 7; i++ {
		if _, closed := w.observe(base.Add(time.Duration(i) * time.Second)); closed {
			t.Fatalf("窓の途中で吐き出しました (i=%d)", i)
		}
	}
	// 2分目の最初の1件で、1分目の 7 が閉じる。
	n, closed := w.observe(base.Add(70 * time.Second))
	if !closed {
		t.Fatal("窓が閉じませんでした")
	}
	if n != 7 {
		t.Errorf("閉じた窓の件数 = %v、want 7", n)
	}
	if n == 1 {
		t.Error("定数 1 を返しています。z-score が恒久的に 0 になる元の壊れ方です")
	}
}

// countWindow の値は分散を持つ。Welford に入れて z が動くことを確かめる。
func TestCountWindowFeedsAUsableBaseline(t *testing.T) {
	d := NewStatAnomalyDetector()
	for _, n := range []float64{5, 6, 4, 5, 6, 5, 4, 5} {
		d.UpdateBaseline("u", "process_exec_count", n)
	}
	r := d.CheckAnomaly("u", "process_exec_count", 400)
	if !r.IsAnomaly {
		t.Fatalf("400 件/分 が異常になりません: %+v", r)
	}
	if r.Severity != "critical" {
		t.Errorf("severity = %q、want critical", r.Severity)
	}
}

// UEBASampledFields が checkUEBAAnomaly のソースと一致していること。
//
// 一覧が実装から遅れると、ingestion 側の到達性テストが「実際には見ていない
// 名前」を検査し、本当に見ている名前を見逃す。台帳は必ず実装に追随させる。
func TestUEBASampledFieldsMatchSource(t *testing.T) {
	src, err := os.ReadFile("alert_pipeline.go")
	if err != nil {
		t.Fatalf("alert_pipeline.go を読めません: %v", err)
	}
	body := functionBody(t, string(src), "checkUEBAAnomaly") +
		functionBody(t, string(src), "uebaEventMetrics") +
		functionBody(t, string(src), "networkBytes")
	// コメントは落とす。壊れていた頃のキー名 ("bytes" など) を経緯として
	// 書き残しているので、コメントごと拾うと直したはずの名前が復活する。
	body = regexp.MustCompile(`(?m)//.*$`).ReplaceAllString(body, "")

	re := regexp.MustCompile(`event\["([a-zA-Z_]+)"\]`)
	seen := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		// "type" は envelope 由来 (flattenNormalizedEvent が写す promoted event
		// type) で、normalizeEventData のペイロードには出ない。UEBASampledFields
		// は「ペイロードに実在すべき欄」の台帳なので、ここには含めない。
		if m[1] == "type" {
			continue
		}
		seen[m[1]] = true
	}
	got := make([]string, 0, len(seen))
	for k := range seen {
		got = append(got, k)
	}
	sort.Strings(got)

	want := append([]string(nil), UEBASampledFields...)
	sort.Strings(want)

	if len(got) != len(want) {
		t.Fatalf("ソースが参照するフィールド %v と UEBASampledFields %v が一致しません", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("ソースが参照するフィールド %v と UEBASampledFields %v が一致しません", got, want)
		}
	}
}

// ─── どのイベントがどの指標に載るか ──────────────────────────

// uebaEventMetrics の表明。**指標の取りこぼしは実行時に何も出さない** ——
// 例外もログも出ず、その指標が 0 件になるだけなので、ここで固定する。
func TestUEBAEventMetricsSelection(t *testing.T) {
	tests := []struct {
		name       string
		event      map[string]interface{}
		wantHours  []string
		wantCounts []string
	}{
		{
			name:       "プロセスイベント",
			event:      map[string]interface{}{"type": "process", "process_name": "bash", "image_path": "/bin/bash", "action": "create"},
			wantHours:  []string{"exec_hour"},
			wantCounts: []string{"process_exec_count"},
		},
		{
			// ★ ファイルイベントも process_name を持つ。種別で分けないと
			// 「ファイルを触った回数」が「プロセスを実行した回数」に化ける。
			// anomaly.go で実際に起きた壊れ方 (DLL ロードがプロセス実行として
			// 数えられ kernel32.dll のアラートが出た) と同じ型。
			name:       "ファイルイベント (process_name を持つが実行ではない)",
			event:      map[string]interface{}{"type": "file", "path": "/etc/passwd", "process_name": "vim", "username": "root"},
			wantHours:  nil,
			wantCounts: []string{"file_op_count"},
		},
		{
			name:       "DNS イベント (process_name を持つが実行ではない)",
			event:      map[string]interface{}{"type": "dns", "query": "example.com", "process_name": "curl"},
			wantHours:  nil,
			wantCounts: []string{"dns_query_count"},
		},
		{
			// wmi_activity の query は WQL で名前解決ではない。種別で分ける
			// 前は dns_query_count に混ざっていた。
			name:       "wmi_activity (query を持つが DNS ではない)",
			event:      map[string]interface{}{"type": "wmi_activity", "query": "SELECT * FROM __InstanceCreationEvent", "user": "SYSTEM"},
			wantHours:  nil,
			wantCounts: nil,
		},
		{
			name:       "Windows ログオン",
			event:      map[string]interface{}{"type": "auth", "logon_type": "10", "action": "login"},
			wantHours:  []string{"login_hour"},
			wantCounts: nil,
		},
		{
			// ★ Linux/macOS のログオン。logon_type は無い。
			// 以前はこれが login_hour に1件も載らなかった。
			name:       "Linux SSH ログオン (logon_type なし)",
			event:      map[string]interface{}{"type": "auth", "action": "login", "auth_method": "key"},
			wantHours:  []string{"login_hour"},
			wantCounts: nil,
		},
		{
			name:       "Windows ログオン失敗",
			event:      map[string]interface{}{"type": "auth", "logon_type": "3", "action": "failed"},
			wantHours:  []string{"login_hour"},
			wantCounts: []string{"auth_fail_count"},
		},
		{
			// 非 Windows の認証失敗は「ログオンした時刻」ではないので
			// login_hour には載せない。失敗回数だけ数える。
			name:       "Linux 認証失敗 (logon_type なし)",
			event:      map[string]interface{}{"type": "auth", "action": "failed"},
			wantHours:  nil,
			wantCounts: []string{"auth_fail_count"},
		},
		{
			name:       "service_installed (実行に準じる)",
			event:      map[string]interface{}{"type": "service_installed", "image_path": `C:\Windows\Temp\x.exe`},
			wantHours:  nil,
			wantCounts: []string{"process_exec_count"},
		},
		{
			// process_name を持つが、UEBA の対象種別ではない。
			name:       "image_load (対象外)",
			event:      map[string]interface{}{"type": "image_load", "process_name": "svchost.exe", "image_loaded": "evil.dll"},
			wantHours:  nil,
			wantCounts: nil,
		},
		{
			name:       "network (カウント特徴量は持たない)",
			event:      map[string]interface{}{"type": "network", "dst_ip": "10.0.0.1", "process_name": "curl", "bytes_sent": 1.0},
			wantHours:  nil,
			wantCounts: nil,
		},
		{
			// type が空なら何も数えない。ingestion は promoteEventType が
			// 空を返したイベントを publish しないので、実運用では起きない。
			name:       "type なし",
			event:      map[string]interface{}{"process_name": "bash", "path": "/tmp/x"},
			wantHours:  nil,
			wantCounts: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hours, counts := uebaEventMetrics(tt.event)
			if !sameStrings(hours, tt.wantHours) {
				t.Errorf("時刻特徴量 = %v、want %v", hours, tt.wantHours)
			}
			if !sameStrings(counts, tt.wantCounts) {
				t.Errorf("カウント特徴量 = %v、want %v", counts, tt.wantCounts)
			}
		})
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
