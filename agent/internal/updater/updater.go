// Package updater implements agent self-update functionality.
// The updater checks the server for newer agent binaries, downloads and verifies
// them, then signals the watchdog to perform the actual restart.
package updater

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/agent/internal/buildvariant"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// UpdateInfo describes an available agent update.
type UpdateInfo struct {
	Version     string `json:"version"`
	URL         string `json:"url"`
	Checksum    string `json:"checksum"` // "sha256:<hex>"
	ForceUpdate bool   `json:"force_update"`
}

// Updater checks and applies agent self-updates.
type Updater struct {
	serverURL      string
	agentID        string
	currentVersion string
	dataDir        string
	httpClient     *http.Client

	// selfDigest は自分の実行ファイルの SHA-256。走っている間は変わらないので
	// 一度だけ計算して覚える（14 MB のハッシュを毎時取り直す意味が無い）。
	selfDigestOnce sync.Once
	selfDigest     string

	// startedAt はこのエージェントが動き出した時刻。**試行記録を片付けて
	// よいかの判断にだけ使う**（clearAttemptsAfterUptime）。New はエージェントの
	// 起動処理の中で呼ばれるので、プロセスの起動時刻とほぼ同じになる。
	startedAt time.Time
}

// New creates a new Updater.
func New(serverURL, agentID, currentVersion, dataDir string) *Updater {
	return &Updater{
		serverURL:      strings.TrimRight(serverURL, "/"),
		agentID:        agentID,
		currentVersion: currentVersion,
		dataDir:        dataDir,
		startedAt:      time.Now(),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// executablePath は自分の実行ファイルの場所を返す。差し替えられるのは、
// 「場所が分からない」経路を通したいときに os.Executable を失敗させる手段が
// 他に無いためで、その経路は本番でも起こりうる（権限・削除済みバイナリ）。
var executablePath = os.Executable

// selfBinaryDigest は自分の実行ファイルのダイジェストを返す。取れなければ "" を
// 返す —— **「読めない」を「古い」と読み替えない。** 権限の問題を毎時の
// ダウンロードに化けさせないため、判定材料が無いことは呼び出し側へそのまま伝える。
//
// 走っている間は中身が変わらないので、一度だけ計算して覚える（14 MB の
// ハッシュを毎時取り直す意味が無い）。取れなかったときも覚える —— 読めない
// 理由は毎時消えるものではないし、毎時ログに出しても増えるのはログだけである。
func (u *Updater) selfBinaryDigest() string {
	u.selfDigestOnce.Do(func() {
		d, err := currentBinaryDigest()
		if err != nil {
			slog.Debug("[updater] 自分のダイジェストを取れません", "error", err)
		}
		u.selfDigest = d
	})
	return u.selfDigest
}

// currentBinaryDigest は、いま走っている実行ファイルの SHA-256 を返す。
// 失敗はそのまま返す —— 呼び出し側は「取れなかった」と「中身が違う」を
// 区別する必要があり、空文字だけでは理由が残らない。
func currentBinaryDigest() (string, error) {
	exe, err := executablePath()
	if err != nil {
		return "", fmt.Errorf("自分の実行ファイルの場所が分かりません: %w", err)
	}
	d, err := wdupdate.FileSHA256(exe)
	if err != nil {
		return "", fmt.Errorf("%s を読めません: %w", exe, err)
	}
	return d, nil
}

// Check queries the server to see if a newer agent version is available.
// Returns nil, nil if the agent is already up to date.
func (u *Updater) Check(ctx context.Context) (*UpdateInfo, error) {
	// 入れ替えが済んでいる試行記録は、ここで片付ける。**サーバへ問い合わせる前。**
	// 問い合わせの後ろに置くと、サーバが落ちている端末では永久に片付かない。
	u.clearAttemptsIfApplied()

	// platform/arch let the server advertise the correct per-platform binary and
	// derive its checksum (avoids checksum/URL mismatch on non-linux agents).
	//
	// variant keeps an enforcing agent enforcing. Without it the server always
	// advertised the default telemetry-only binary, so an endpoint installed
	// with the eBPF/LSM build would quietly downgrade to the non-enforcing one
	// at its next self-update — prevention gone, no error raised. Empty for the
	// default build, so servers predating this parameter behave as before.
	url := fmt.Sprintf("%s/api/v1/agents/%s/update-check?version=%s&platform=%s&arch=%s&variant=%s",
		u.serverURL, u.agentID, u.currentVersion, runtime.GOOS, runtime.GOARCH,
		buildvariant.Name)

	// **版だけでは「同じ実体か」を答えられない。**
	//
	// 2026-09-23、検証端末 WIN-ENDPOINT-01 のエージェントが 9/16 のビルドのまま
	// 1 週間取り残されていた。サーバは正しい新しいバイナリを配っていたのに、
	// update-check が `currentVersion == latestVersion` で「最新です」と答え
	// 続けていた —— 新旧どちらも `v1.4.14` を名乗るためである（中身は別物で、
	// サイズも 14,813,696 → 14,833,664 と違った）。
	//
	// 版を上げずにマージされた修正は、この判定では**永久に届かない**。
	// ウォッチドッグ側が同じ端末で更新されたのは、そちらの判定がダイジェスト
	// だからである（internal/updater/watchdog.go）。同じ材料をこちらにも渡す。
	//
	// 取れないときは付けない。サーバは省略を「比較材料が無い」として扱い、
	// 版だけの判定に戻る（この旗を知らないサーバも同じ挙動になる）。
	if d := u.selfBinaryDigest(); d != "" {
		url += "&sha256=" + d
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build update-check request: %w", err)
	}

	resp, err := u.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("update-check request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		// Up to date
		return nil, nil
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update-check: server returned %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, fmt.Errorf("read update-check response: %w", err)
	}

	// If the server responded with {"up_to_date": true}, no update needed.
	var raw map[string]interface{}
	if err := json.Unmarshal(body, &raw); err == nil {
		if upToDate, ok := raw["up_to_date"].(bool); ok && upToDate {
			return nil, nil
		}
	}

	var info UpdateInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("parse update-check response: %w", err)
	}

	if info.Version == "" {
		return nil, nil
	}

	return &info, nil
}

// Apply downloads the new binary, verifies it against the signed release
// manifest, writes it to disk, and creates a .update-pending marker file. The
// watchdog handles the restart.
//
// ★ 期待ダイジェストの出どころが `info`（＝サーバの言い分）から、ベンダ鍵で署名
// されたマニフェストに変わっている。以前は「サーバが配ったバイナリを、サーバが
// 配ったチェックサムで検証する」形で、配布サーバを取られると素通りだった（P1-9）。
//
// **署名が無い／検証できない場合はフォールバックせずに更新を中止する。**
// 「署名が無ければチェックサムで代用」は、攻撃者が署名を削るだけで元の弱さに
// 戻せるので、緩和策ではなく穴である。この方針の運用上の帰結として、署名済み
// マニフェストを置いていない配布元からは更新できない（docs/ops/リリース署名手順.md）。
func (u *Updater) Apply(ctx context.Context, info *UpdateInfo) error {
	// 0. **同じ版を何度も適用しない。**
	//
	// 適用は「新しいバイナリを置いて、終了して、ウォッチドッグに入れ替えて
	// もらう」形なので、**入れ替えが失敗する環境では永久ループになります。**
	// 2026-09-08 に検証端末で実測: systemd の ReadWritePaths が /etc/edr を
	// 別マウントにするため入れ替えが EXDEV で落ち、
	//
	//	適用 → 終了 → 入れ替え失敗 → 旧版で再起動 → 30 秒後にまた適用
	//
	// を 33 秒周期で延々繰り返していました。**サーバから見ると「更新を提示
	// している」だけで、端末が回り続けていることは分かりません。**
	//
	// 入れ替え側は直しましたが (cmd/watchdog の moveIntoPlace)、
	// **回り続けないことを更新側でも担保します** —— 入れ替えが失敗する理由は
	// 今回の EXDEV だけとは限らず、そのたびに端末が再起動を続けるのは、
	// 更新が入らないことより重い障害です。
	//
	// **数える単位は版ではなく、入れようとしている実体（ダイジェスト）。**
	// 版で数えると、版を据え置いたまま中身だけ入れ替える更新——この枝が
	// 配れるようにしたもの——が、成功しても数え直されない。入れ替えが毎回
	// 成功していても 3 回目で上限に当たり、以後その版には二度と更新が
	// 入らなくなる。ウォッチドッグ側 (watchdog.go) は元から目標ダイジェストで
	// 数えている。
	key := applyAttemptKey(info)
	if u.attemptsExhausted(key) {
		return abortf(AbortAttemptsExhausted, "更新を中止しました: %s の適用を %d 回試しましたが、"+
			"再起動後も中身が変わっていません。バイナリの入れ替えが失敗しています"+
			"（ウォッチドッグのログを確認してください）", applyAttemptLabel(info), maxApplyAttempts)
	}

	// 1. 署名された一覧を先に確定させる。ここを通らない限り何もダウンロードしない。
	manifest, err := u.fetchSignedManifest(ctx)
	if err != nil {
		return abortf(AbortUnverifiable, "更新を中止しました（真正性を確認できません）: %w", err)
	}

	// 2. サーバが広告してきた版と、署名された版が一致すること。
	//    ここを見ないと、攻撃者は「古いが正規に署名された版」を新版と称して配れる。
	if info.Version != manifest.Version {
		return abortf(AbortVersionMismatch, "更新を中止しました: 広告された版 %q が署名済みマニフェストの版 %q と一致しません",
			info.Version, manifest.Version)
	}

	// 2.5. **版が下がっていないこと。** 署名は「我々が作ったもの」しか言わないので、
	//      過去に正規署名された一式の再生は署名では止まりません（台帳 P1-9 残1）。
	//      正当なロールバックはマニフェスト自身の降格許可で通します（downgrade.go）。
	if err := checkNotADowngrade(manifest, u.currentVersion, time.Now()); err != nil {
		return err
	}

	// 3. 自分の identity に対応する配布物が一覧にあること。
	//    variant を完全一致で引くので、防御版が既定ビルドへ静かに落ちることはない。
	want, ok := manifest.Find("agent", runtime.GOOS, runtime.GOARCH, buildvariant.Name)
	if !ok {
		return abortf(AbortNoVariant, "更新を中止しました: 署名済みマニフェストに %s/%s variant=%q 向けの agent がありません",
			runtime.GOOS, runtime.GOARCH, buildvariant.Name)
	}

	// Resolve download URL: may be relative (e.g. "/downloads/edr-agent-linux-amd64")
	downloadURL := info.URL
	if strings.HasPrefix(downloadURL, "/") {
		downloadURL = u.serverURL + downloadURL
	}

	// Move to final destination: {dataDir}/edr-agent.new
	newBinPath := filepath.Join(u.dataDir, "edr-agent.new")
	if runtime.GOOS == "windows" {
		newBinPath = filepath.Join(u.dataDir, "edr-agent.new.exe")
	}

	if err := u.downloadVerified(ctx, downloadURL, want, newBinPath); err != nil {
		return err
	}

	// Write the .update-pending marker file so the watchdog knows to swap binaries
	markerPath := filepath.Join(u.dataDir, ".update-pending")
	// sha256 は署名済みマニフェストの値。据えるウォッチドッグが、写した中身と照合する。
	markerContent := fmt.Sprintf(`{"new_binary":%q,"version":%q,"timestamp":%q,"sha256":%q}`,
		newBinPath, info.Version, time.Now().UTC().Format(time.RFC3339),
		strings.TrimPrefix(want.SHA256, "sha256:"))
	if err := os.WriteFile(markerPath, []byte(markerContent), 0644); err != nil {
		return fmt.Errorf("write update-pending marker: %w", err)
	}

	u.recordAttempt(key)
	return nil
}

// downloadVerified は downloadURL を落とし、**署名済みマニフェストの値**と
// 突き合わせてから destPath へ据えます。
//
// エージェントとウォッチドッグで同じ関数を通します。**検証の門を 2 か所に
// 書くと、片方だけが緩む**からです（この repo は「同じ事実が複数箇所にあって
// 実装のたびに片方が置き去りになる」を繰り返し踏んでいます）。
func (u *Updater) downloadVerified(ctx context.Context, downloadURL string, want ReleaseArtifact, destPath string) error {
	// Download to a temp file first
	tmpFile, err := os.CreateTemp(u.dataDir, "edr-agent-download-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		// Clean up the temp file on any error path (file may already be removed on success)
		if _, statErr := os.Stat(tmpPath); statErr == nil {
			_ = os.Remove(tmpPath)
		}
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("build download request: %w", err)
	}

	// Use a longer timeout for the actual binary download
	dlClient := &http.Client{Timeout: 10 * time.Minute}
	resp, err := dlClient.Do(req)
	if err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("download binary: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_ = tmpFile.Close()
		return fmt.Errorf("download binary: server returned %d", resp.StatusCode)
	}

	// Stream download while computing SHA-256
	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmpFile, h), resp.Body)
	_ = tmpFile.Close()
	if err != nil {
		return fmt.Errorf("stream download: %w", err)
	}
	if written == 0 {
		return fmt.Errorf("downloaded binary is empty")
	}

	// 4. ダイジェストは **署名済みマニフェストの値** と突き合わせる。
	//    info.Checksum（サーバの言い分）は照合に使わない——それを使うことが P1-9 の
	//    欠陥そのものだった。
	gotHex := fmt.Sprintf("%x", h.Sum(nil))
	expected := strings.TrimPrefix(want.SHA256, "sha256:")
	if !strings.EqualFold(gotHex, expected) {
		return abortf(AbortDigestMismatch, "更新を中止しました: ダイジェスト不一致 got sha256:%s, want sha256:%s（署名済みマニフェスト %s より）",
			gotHex, expected, want.Filename)
	}
	// サイズも一覧に含まれているので確認する。ダイジェストが一致していれば冗長だが、
	// 取り違えを早期に、読みやすい形で落とすため。
	if want.Bytes > 0 && written != want.Bytes {
		return abortf(AbortSizeMismatch, "更新を中止しました: サイズ不一致 got %d bytes, want %d bytes（署名済みマニフェスト %s より）",
			written, want.Bytes, want.Filename)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		// Rename may fail across device boundaries; fall back to copy
		if err2 := copyFile(tmpPath, destPath); err2 != nil {
			return fmt.Errorf("install new binary: %w (rename: %v, copy: %v)", err, err, err2)
		}
	}

	// Make executable on Unix
	if runtime.GOOS != "windows" {
		if err := os.Chmod(destPath, 0755); err != nil {
			return fmt.Errorf("chmod new binary: %w", err)
		}
	}
	return nil
}

// applyAttemptKey は適用の試行を数える単位を返す。
//
// **配ろうとしている実体のダイジェスト。** 版ではないのは、版を据え置いたまま
// 中身だけ差し替える更新があるからで、そこを版で数えると成功した適用まで
// 同じ山に積み上がる（Apply の先頭に書いた通り）。
//
// ダイジェストが無いときだけ版に戻す。この旗を知らないサーバが相手のときで、
// そちらでは版が上がらない限り更新自体が提示されないので、版で数えて困らない。
//
// なお、この変更で既存の記録（版で書かれている）とは鍵が変わるため、
// 更新中の端末では数えが一度だけ 1 に戻る。上限の目的は「壊れた環境で回り
// 続けるのを数分で打ち切る」ことなので、1 周期ぶん遅れて効くのは許容する。
func applyAttemptKey(info *UpdateInfo) string {
	if d := strings.TrimPrefix(strings.ToLower(info.Checksum), "sha256:"); d != "" {
		return d
	}
	return info.Version
}

// applyAttemptLabel は打ち切りの理由に出す名前。ダイジェストは長いので頭だけ、
// 版しか無いときは版をそのまま出す。
func applyAttemptLabel(info *UpdateInfo) string {
	key := applyAttemptKey(info)
	if key == info.Version {
		return "版 " + info.Version
	}
	return fmt.Sprintf("版 %s (%s)", info.Version, shortDigest(key))
}

// maxApplyAttempts は同じ版を適用しようとする回数の上限。
//
// 3 回にしてあるのは、1 回目の失敗が一時的（ディスクが一瞬埋まった、
// 書き込み中に落ちた）である可能性を残しつつ、**壊れた環境で端末が
// 再起動を続ける時間を数分で打ち切る**ため。
const maxApplyAttempts = 3

// applyAttempts は {dataDir}/.update-attempts の中身。
//
// Version は「何を適用しようとしたか」の識別子であって、必ずしも版番号では
// ありません。**ウォッチドッグには版がありません**（`-X main.version` が
// 効いていない出荷物が現に存在する）ので、そちらは目標ダイジェストを入れます。
// JSON のキー名は既存の記録を読み続けるためにそのままです。
type applyAttempts struct {
	Version  string `json:"version"`
	Attempts int    `json:"attempts"`
}

func (u *Updater) attemptsPath() string {
	return filepath.Join(u.dataDir, ".update-attempts")
}

// attemptsExhausted は、同じ版を上限まで適用し終えているかを答える。
//
// **error を返さない形にしてある。** 記録が無い・読めない・壊れている場合は
// 「数えられない」であって失敗ではなく、答えは false（＝止めない）。
// 数えられないことを理由に更新を諦めるのは、この歯止めが防ごうとしている
// 障害より重い。error を返す形にすると、その nil が
// 「失敗したのに成功を返している」と同じ形に見え、実際 sensor_start_test.go に
// そう指摘された —— **問いに答える関数は、操作の成否を返す関数と混ぜない。**
//
// 版が変わっていれば数え直す（別の更新は別の試行）。
func (u *Updater) attemptsExhausted(version string) bool {
	return attemptsExhaustedIn(u.attemptsPath(), version)
}

func attemptsExhaustedIn(path, version string) bool {
	b, err := os.ReadFile(path) // #nosec G304 -- path は dataDir 内の固定名
	if err != nil {
		return false
	}
	var a applyAttempts
	if err := json.Unmarshal(b, &a); err != nil {
		return false
	}
	return a.Version == version && a.Attempts >= maxApplyAttempts
}

// recordAttempt は適用の試行を 1 回数える。版が変われば 1 から数え直す。
func (u *Updater) recordAttempt(version string) {
	recordAttemptIn(u.attemptsPath(), version)
}

func recordAttemptIn(path, version string) {
	a := applyAttempts{Version: version, Attempts: 1}
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- 同上
		var prev applyAttempts
		if json.Unmarshal(b, &prev) == nil && prev.Version == version {
			a.Attempts = prev.Attempts + 1
		}
	}
	b, err := json.Marshal(a)
	if err != nil {
		return
	}
	// 書けなくても更新自体は続ける（歯止めが利かないだけ）。
	_ = os.WriteFile(path, b, 0o644)
}

// clearAttemptsAfterUptime は、試行記録を片付けてよくなるまでの連続稼働時間。
//
// **「置かれた」と「据わった」は違う。** エージェントの初回確認は起動 30 秒後に
// 走り、ウォッチドッグの巻き戻し窓は 60 秒である（cmd/watchdog の
// updateStableThreshold と shouldRollback: 更新直後 60 秒未満で落ちた実体は
// 壊れているとみなして前の版へ戻す）。走っているだけで片付けると、
//
//	入れ替え → 30 秒後に数えを消す → 45 秒後に落ちる → 巻き戻る
//	→ また同じ実体を入れる → …
//
// が**無限に回り、上限 3 が永久に効かない**。回ったことは実測されている
// (2026-09-01 の ETW 残存、2026-10-06 の 1.4.21→1.4.25。cmd/agent/main.go と
// cmd/watchdog/main.go のコメント)。歯止めはこの形を数分で打ち切るために
// あるので、**巻き戻し窓を生き延びた証拠が出るまで数えを残す。**
//
// 同じ中身を配られ続ける形（版の文字列だけが食い違う設定ミス）も、これで
// 上限が効いたままになる —— その形では初回確認（30 秒）で毎回適用に入るので、
// エージェントはここまで生き延びない。
//
// ウォッチドッグ側の 60 秒とは別に持っている（あちらは package main で
// 取り込めない）。食い違わないことは attempts_survival_test.go の
// TestOurWaitExceedsTheWatchdogRollbackWindow が、ウォッチドッグの原文を
// 読んで確かめる。
const clearAttemptsAfterUptime = 5 * time.Minute

// settledFor は、このエージェントが d だけ続けて動けたかを答える。
//
// **起動時刻が入っていなければ「据わっていない」と答える。** ゼロ値の
// time.Time を素朴に引き算すると time.Since は 2000 年あまりを返すので、
// New を通らずに組んだ Updater では判定が常に通り、歯止めが黙って外れる。
// ここが防いでいるのは「落ちて巻き戻る実体が、落ちる前に数えを消す」形
// なので、**分からないときは消さない側へ倒す**（ゼロ値が安全側になる）。
func (u *Updater) settledFor(d time.Duration) bool {
	if u.startedAt.IsZero() {
		return false
	}
	return time.Since(u.startedAt) >= d
}

// clearAttemptsIfApplied は、記録が指している実体がもう走っているなら数えを捨てる。
//
// **成功しても誰も片付けないので、記録は装填されたまま次の更新を待つ。**
// 実測 (2026-10-14, 検証端末 WIN-ENDPOINT-01 / WIN-ENDPOINT-02): 1.4.26 への
// 更新は成功して両機とも 1.4.26 で動いているのに、`.update-attempts` は
// attempts=2 のまま残っていた（入れ替えの最中に適用が二度走る形がある）。
// 上限は 3 なので、**同じ実体がもう一度配られたら残りは 1 回**で、そこで
// 「入れ替えが失敗しています」と永久に断るようになる —— 入れ替えは成功して
// いたのに、である。同じ実体がまた配られるのは、観察で前の版へ戻した後や、
// 古い実体へ入れ直した後に起きる。
//
// 入れ替わったことの証拠は**いま走っている実行ファイルのダイジェスト**であって、
// 版ではない（版を据え置いて中身だけ差し替える更新があるので、版は証拠に
// ならない）。ウォッチドッグ側は観察を抜けた時点で自分の記録を消している
// (cmd/watchdog の releaseProbation)。同じことをこちらでもする。
//
// 版で書かれた古い形の記録はここでは消えない（ダイジェストと一致しないため）。
// そちらは版が上がらない限り更新が提示されない経路のもので、次の版の記録に
// 上書きされる。
//
// **読めない・壊れている・別の相手の記録は、どれも「片付けない」で足りる。**
// だから失敗の枝を 1 つも作らず、片付けてよい条件が揃ったときだけ進む肯定形で
// 書いてある（`internal/agentcontract` が数えている「失敗を return で片付ける
// 箇所」を増やさないため。上限を上げる前に、上げずに済む形を選ぶ）。
func (u *Updater) clearAttemptsIfApplied() {
	if !u.settledFor(clearAttemptsAfterUptime) {
		// まだ巻き戻し窓を抜けた証拠が無い。**据わったとは言えない。**
		return
	}
	self := u.selfBinaryDigest()
	if self == "" {
		// 自分のダイジェストが読めない。**「読めない」を「入れ替わった」と
		// 読み替えない** —— 歯止めを外す側へ倒すことになる。
		return
	}
	var a applyAttempts
	b, err := os.ReadFile(u.attemptsPath()) // #nosec G304 -- dataDir 内の固定名
	if err == nil && json.Unmarshal(b, &a) == nil && a.Version == self {
		if rerr := os.Remove(u.attemptsPath()); rerr == nil {
			slog.Info("[updater] 適用済みの更新の試行記録を片付けました",
				"sha256", shortDigest(self), "attempts", a.Attempts)
		} else {
			slog.Debug("[updater] 適用済みの試行記録を片付けられません", "error", rerr)
		}
	}
}

// copyFile copies src to dst (used as rename fallback across devices).
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
