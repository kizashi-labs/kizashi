// Package installbinary は、端末のエージェント実体を手で入れ替える手順
// （`edr-agent install-binary`）を 1 本にまとめたもの。
//
// ## なぜ要るか
//
// 2026-09-29（2 回）・10-01・10-05 に、RHEL の検証端末
// (i-0123456789abcdef3) でエージェントの実体を手で入れ替えた。手順は毎回同じ
// 8 段だった:
//
//  1. 署名済みマニフェストと sha256 を突き合わせる
//  2. サービスを止める
//  3. 本体を退避する
//  4. 入れ替える
//  5. restorecon（SELinux）
//  6. **/etc/edr-agent/agent.sha256 を新しいハッシュにする**
//  7. **置かれたままの更新（.update-pending / .update-attempts / edr-agent.new）を片付ける**
//  8. サービスを起こす
//
// **10-01 の回は 6 と 7 を飛ばした。** 結果:
//
//   - 起動時の自己検査 (internal/integrity) が `binary_modified` を上げた
//   - 更新側 (internal/updater の Apply) は試行の記録を見て
//     「3 回試して中止」を **4 日間、毎時**出し続けた
//
// どちらも「手順を覚えている人が全部やる」ことに頼っていたのが原因で、
// 手順を正しく書き直しても次の誰かがまた飛ばす。**飛ばせない形にする。**
//
// ## 何をしないか
//
//   - **ハッシュが合わなければ何も変えない。** 止める前・退避する前に確かめる。
//   - **消さない。** 退避した本体は時刻付きで残し、置かれたままの更新は
//     dataDir 内の退避先へ移すだけにする（何が残っていたかは後から調べる材料）。
//   - **ディレクトリをまたいで rename しない。** systemd の ReadWritePaths は
//     同じファイルシステムでも別マウントに見せるので EXDEV になる
//     （2026-09-08、cmd/watchdog の moveIntoPlace）。実体は入れ替え先と
//     同じディレクトリへ一度写してから、その中で rename する。退避先も
//     同じディレクトリ・同じ dataDir の中に置く。
//   - **書けるかを先に確かめる。** 入れ替え先か dataDir が読み取り専用だと、
//     本体を入れ替えたのに agent.sha256 を書けない、という最悪の中途半端が
//     起きる。止める前に両方へ試し書きし、書けなければ何もしない。
package installbinary

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/integrity"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// StagedUpdateFiles は、エージェントの自動更新が dataDir に置く名前。
// 入れ替えのときに退避する。
//
// **サーバのインストーラ（server/internal/api/handlers/installer_linux_script.go
// の place_binaries）も、入れ直しのときに同じものを捨てている**（#1359）。
// 名前が片方だけ増えると、もう片方の経路で同じ事故（入れ直した実体が古い
// staged 版で上書きされる・試行の上限で更新が止まる）が起きるので、
// staged_files_test.go が両者を突き合わせる。
//
// ウォッチドッグの印（.watchdog-update-pending など）は含めない。ここで
// 入れ替えるのはエージェントだけで、ウォッチドッグの staged 更新は
// エージェントの実体を上書きしない（インストーラはウォッチドッグも入れ直すので
// そちらも捨てている）。
func StagedUpdateFiles(goos string) []string {
	newBin := "edr-agent.new"
	if goos == "windows" {
		// internal/updater の Apply と同じ名前。
		newBin = "edr-agent.new.exe"
	}
	return []string{".update-pending", ".update-attempts", newBin}
}

// Service は止めて起こす相手（systemd の unit、Windows のサービス）。
type Service interface {
	IsActive(name string) (bool, error)
	Stop(name string) error
	Start(name string) error
}

// ErrNoSELinux は Relabel が「ラベルの仕組みが無いので何もしなかった」と答えるときに返す。
var ErrNoSELinux = errors.New("SELinux が無効です")

// Plan は何をどこへ入れるか。
type Plan struct {
	// Source は入れる実体。
	Source string
	// ExpectSHA256 は Source が持つべきダイジェスト（16 進。"sha256:" は付いていてよい）。
	ExpectSHA256 string
	// Target は入れ替え先（サービスが起動する実体）。
	Target string
	// DataDir はエージェントの dataDir（config.DataDir）。agent.sha256 と
	// 置かれたままの更新はここにある。
	DataDir string
	// Units は止めて起こすサービス。動いていたものだけを止め、それを起こし直す。
	// どれも動いていなければ先頭を起こす。
	Units []string
}

// Options は手順の差し替え口。
type Options struct {
	Service Service
	// Relabel は入れ替えた実体のラベルを直す（Linux の restorecon）。nil なら飛ばす。
	// 仕組みが無い端末では ErrNoSELinux を返す。
	Relabel func(path string) error
	// Prepare は、入れ替え先の隣に写した実体（staged）へ、元の実体（original）の
	// 属性を移す。Windows では DACL（icacls で見える権限）—— 写しは
	// ディレクトリから継承した権限しか持たず、元の実体に明示的に付いていた
	// 権限が入れ替えで消えるため。nil なら飛ばす。
	//
	// サービスを止める前に呼ぶので、失敗しても端末は何も変わらない。
	// 巻き戻しで退避から写し直すときにも呼ぶ（original は退避した本体）。
	Prepare func(staged, original string) error
	// NoStart なら最後にサービスを起こさない。
	NoStart bool
	// Settle は起こしてから「動いているか」を確かめるまで待つ時間。
	// systemd の start は Type=simple だと exec 前に戻るので、すぐ見ても分からない。
	Settle time.Duration
	Now    func() time.Time
	Log    *slog.Logger
	// GOOS は退避する名前を選ぶため（検査で差し替える）。空なら runtime.GOOS。
	GOOS string
}

// Result は何をしたか。
type Result struct {
	// AlreadyInstalled は入れ替え先が既に同じ実体だったこと。そのときは
	// 退避も入れ替えもせず、6・7 だけを行う（10-01 の飛ばしを後から直す用途）。
	AlreadyInstalled bool
	Backup           string
	SetAsideDir      string
	SetAside         []string
	Started          []string
	RelabelWarning   error
}

// Outcome は失敗したときに端末がどの状態にあるか。終了コードになる。
type Outcome int

const (
	// Unchanged は何も変えずに中止した。
	Unchanged Outcome = 1
	// RolledBack は変更を始めた後に失敗し、元に戻した。
	RolledBack Outcome = 2
	// RollbackFailed は元に戻せなかった。手で直す必要がある。
	RollbackFailed Outcome = 3
	// NotRunning は入れ替えは終わったが、サービスが動いていない。
	NotRunning Outcome = 4
)

// Error は失敗と、そのときの端末の状態。
type Error struct {
	Outcome Outcome
	Err     error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func abort(format string, args ...any) error {
	return &Error{Outcome: Unchanged, Err: fmt.Errorf(format, args...)}
}

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// NormalizeDigest は "sha256:ABC…" を "abc…" にし、64 桁の 16 進でなければ誤りを返す。
func NormalizeDigest(s string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "sha256:")))
	if !hexDigest.MatchString(d) {
		return "", fmt.Errorf("sha256 は 64 桁の 16 進で指定してください: %q", s)
	}
	return d, nil
}

// Run は 8 段を順に行う。失敗は *Error で返し、Outcome が端末の状態を表す。
func Run(p Plan, o Options) (*Result, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.GOOS == "" {
		o.GOOS = runtime.GOOS
	}
	log := o.Log
	res := &Result{}

	// ─── 1. ハッシュの確認（ここで合わなければ何も変えない） ───
	want, err := NormalizeDigest(p.ExpectSHA256)
	if err != nil {
		return nil, abort("%w", err)
	}
	got, err := wdupdate.FileSHA256(p.Source)
	if err != nil {
		return nil, abort("入れる実体を読めません (%s): %w", p.Source, err)
	}
	if got != want {
		return nil, abort("ハッシュが一致しません。何も変更していません: %s は sha256:%s、期待値は sha256:%s",
			p.Source, got, want)
	}
	log.Info("[1/8] ハッシュが一致しました", "source", p.Source, "sha256", want)

	current, err := wdupdate.FileSHA256(p.Target)
	if err != nil {
		return nil, abort("入れ替え先を読めません (%s)。--target を確認してください: %w", p.Target, err)
	}
	res.AlreadyInstalled = current == want
	if res.AlreadyInstalled {
		log.Info("入れ替え先は既に同じ実体です。退避と入れ替えは行わず、整合性ハッシュと置かれたままの更新だけを片付けます",
			"target", p.Target)
	}
	fi, err := os.Stat(p.DataDir)
	if err != nil {
		return nil, abort("dataDir がありません。--config を確認してください: %w", err)
	}
	if !fi.IsDir() {
		return nil, abort("dataDir がディレクトリではありません (%s)。--config を確認してください", p.DataDir)
	}

	// 書けるかを止める前に確かめる。読み取り専用の dataDir では、入れ替えた後で
	// agent.sha256 を書けずに止まる —— 10-01 と同じ結果を自分で作ることになる。
	for _, dir := range []string{filepath.Dir(p.Target), p.DataDir} {
		if err := writable(dir); err != nil {
			return nil, abort("%s に書き込めません（読み取り専用のマウントか権限を確認してください）。何も変更していません: %w", dir, err)
		}
	}

	// 入れ替え先と同じディレクトリへ先に写しておく。ここで落ちても（容量・権限）
	// サービスはまだ止めていない。
	tmp := p.Target + ".install-tmp"
	if !res.AlreadyInstalled {
		_ = os.Remove(tmp)
		if err := copyExecutable(p.Source, tmp); err != nil {
			_ = os.Remove(tmp)
			return nil, abort("入れ替え先のディレクトリへ写せません。何も変更していません: %w", err)
		}
		// 写した後の中身をもう一度確かめる。入るのはこちらなので。
		if d, err := wdupdate.FileSHA256(tmp); err != nil || d != want {
			_ = os.Remove(tmp)
			return nil, abort("写した実体のハッシュが一致しません (%s)。何も変更していません", tmp)
		}
		if o.Prepare != nil {
			if err := o.Prepare(tmp, p.Target); err != nil {
				_ = os.Remove(tmp)
				return nil, abort("元の実体の権限を写しへ移せません。何も変更していません: %w", err)
			}
			log.Info("元の実体の権限を写しへ移しました", "from", p.Target, "to", tmp)
		}
	}

	// ─── 2. サービスを止める ───
	var wasActive []string
	for _, u := range p.Units {
		active, err := o.Service.IsActive(u)
		if err != nil {
			_ = os.Remove(tmp)
			return nil, abort("サービス %s の状態を確認できません: %w", u, err)
		}
		if active {
			wasActive = append(wasActive, u)
		}
	}
	var stopped []string
	for _, u := range wasActive {
		if err := o.Service.Stop(u); err != nil {
			_ = os.Remove(tmp)
			for _, s := range stopped {
				_ = o.Service.Start(s)
			}
			return nil, abort("サービス %s を止められません。何も変更していません: %w", u, err)
		}
		stopped = append(stopped, u)
		log.Info("[2/8] サービスを止めました", "service", u)
	}
	if len(wasActive) == 0 {
		log.Info("[2/8] 動いているサービスはありません", "services", p.Units)
	}

	// ここから先は端末を変える。失敗したら逆順に戻す。
	var undo []func() error
	fail := func(stage string, cause error) (*Result, error) {
		log.Error("失敗しました。元に戻します", "stage", stage, "error", cause)
		_ = os.Remove(tmp)
		var rbErrs []error
		for i := len(undo) - 1; i >= 0; i-- {
			if err := undo[i](); err != nil {
				rbErrs = append(rbErrs, err)
			}
		}
		for _, u := range stopped {
			if err := o.Service.Start(u); err != nil {
				rbErrs = append(rbErrs, fmt.Errorf("サービス %s を起こせません: %w", u, err))
			}
		}
		if len(rbErrs) > 0 {
			return nil, &Error{Outcome: RollbackFailed, Err: fmt.Errorf(
				"%s に失敗し、元に戻すことにも失敗しました。手で直してください: %w（戻せなかったもの: %v）",
				stage, cause, errors.Join(rbErrs...))}
		}
		return nil, &Error{Outcome: RolledBack, Err: fmt.Errorf("%s に失敗したため元に戻しました: %w", stage, cause)}
	}

	ts := o.Now().UTC().Format("20060102T150405Z")

	// ─── 3. 本体を退避する / 4. 入れ替える ───
	if !res.AlreadyInstalled {
		backup, err := keepBackup(p.Target, p.Target+".bak-"+ts)
		if err != nil {
			return fail("本体の退避", err)
		}
		res.Backup = backup
		log.Info("[3/8] 本体を退避しました", "backup", backup)

		if err := rename(tmp, p.Target); err != nil {
			return fail("入れ替え", err)
		}
		undo = append(undo, func() error {
			// 退避は残したまま、写しを元の名前に戻す（退避は証拠として残す）。
			if err := copyExecutable(backup, tmp); err != nil {
				return fmt.Errorf("本体を戻せません: %w", err)
			}
			if o.Prepare != nil {
				if err := o.Prepare(tmp, backup); err != nil {
					return fmt.Errorf("戻す本体へ権限を移せません: %w", err)
				}
			}
			if err := rename(tmp, p.Target); err != nil {
				return fmt.Errorf("本体を戻せません: %w", err)
			}
			if o.Relabel != nil {
				_ = o.Relabel(p.Target)
			}
			return nil
		})
		log.Info("[4/8] 入れ替えました", "target", p.Target)
	} else {
		log.Info("[3/8][4/8] 同じ実体なので退避と入れ替えは飛ばします")
	}

	// ─── 5. ラベルを直す ───
	if o.Relabel != nil {
		if err := o.Relabel(p.Target); errors.Is(err, ErrNoSELinux) {
			log.Info("[5/8] SELinux が無効なので、ラベルの修正は不要です")
		} else if err != nil {
			// 止めはしない。ラベルが違えば起動しないので、8 の確認で分かる。
			res.RelabelWarning = err
			log.Warn("[5/8] ラベルを直せませんでした。起動に失敗する場合は restorecon を手で実行してください",
				"target", p.Target, "error", err)
		} else {
			log.Info("[5/8] ラベルを直しました", "target", p.Target)
		}
	} else {
		log.Info("[5/8] ラベルの修正は不要です")
	}

	// ─── 6. 整合性ハッシュ ───
	var setAside string
	ensureSetAside := func() error {
		if res.SetAsideDir != "" {
			return nil
		}
		// 同じ秒に流した前の回の退避先には混ぜない。
		dir, err := freshName(filepath.Join(p.DataDir, "install-binary-"+ts), func(name string) error {
			return os.Mkdir(name, 0o700)
		})
		if err != nil {
			return err
		}
		setAside = dir
		res.SetAsideDir = dir
		return nil
	}
	hashPath := integrity.HashPath(p.DataDir)
	oldHash, oldErr := os.ReadFile(hashPath) // #nosec G304 -- dataDir 内の固定名
	if oldErr == nil {
		// 前の値も残す（何と食い違っていたかは、改ざん警報を調べるときの材料）。
		if err := ensureSetAside(); err != nil {
			return fail("退避先の作成", err)
		}
		if err := os.WriteFile(filepath.Join(setAside, filepath.Base(hashPath)), oldHash, 0o600); err != nil { // #nosec G703 -- dataDir は root の操作者が渡した設定（unit の --config）から決まる
			return fail("前の整合性ハッシュの退避", err)
		}
	}
	if err := integrity.UpdateFor(p.DataDir, p.Target); err != nil {
		return fail("整合性ハッシュの書き込み", err)
	}
	undo = append(undo, func() error {
		if oldErr == nil {
			return os.WriteFile(hashPath, oldHash, 0o600) // #nosec G703 -- 同上
		}
		return os.Remove(hashPath)
	})
	written, err := os.ReadFile(hashPath) // #nosec G304
	if err != nil {
		return fail("整合性ハッシュの確認", err)
	}
	if strings.TrimSpace(string(written)) != want {
		return fail("整合性ハッシュの確認", fmt.Errorf("%s が sha256:%s になっていません", hashPath, want))
	}
	log.Info("[6/8] 整合性ハッシュを更新しました", "path", hashPath, "sha256", want)

	// ─── 7. 置かれたままの更新を退避する ───
	for _, name := range StagedUpdateFiles(o.GOOS) {
		src := filepath.Join(p.DataDir, name)
		// 無いのは普通（更新が置かれていない端末）。それ以外の理由で見えないなら
		// 片付けたと言えないので止める —— 残っていれば 10-01 と同じことが起きる。
		_, err := lstat(src)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fail("置かれたままの更新の確認 ("+name+")", err)
		}
		if err := ensureSetAside(); err != nil {
			return fail("退避先の作成", err)
		}
		dst := filepath.Join(setAside, name)
		// 同じ dataDir の中の rename。消さない。
		if err := rename(src, dst); err != nil {
			return fail("置かれたままの更新の退避 ("+name+")", err)
		}
		undo = append(undo, func() error { return rename(dst, src) })
		res.SetAside = append(res.SetAside, name)
	}
	if len(res.SetAside) > 0 {
		log.Info("[7/8] 置かれたままの更新を退避しました", "moved", res.SetAside, "to", setAside)
	} else {
		log.Info("[7/8] 置かれたままの更新はありません")
	}

	// ─── 8. サービスを起こす ───
	if o.NoStart {
		log.Info("[8/8] --no-start のため起動しません", "services", wasActive)
		return res, nil
	}
	toStart := wasActive
	if len(toStart) == 0 && len(p.Units) > 0 {
		toStart = p.Units[:1]
	}
	var notRunning []string
	for _, u := range toStart {
		if err := o.Service.Start(u); err != nil {
			log.Error("サービスを起動できません", "service", u, "error", err)
			notRunning = append(notRunning, u)
			continue
		}
		res.Started = append(res.Started, u)
	}
	if o.Settle > 0 {
		time.Sleep(o.Settle)
	}
	for _, u := range res.Started {
		if active, err := o.Service.IsActive(u); err != nil || !active {
			notRunning = append(notRunning, u)
		}
	}
	if len(notRunning) > 0 {
		return res, &Error{Outcome: NotRunning, Err: fmt.Errorf(
			"入れ替えは完了しましたが、サービス %v が動いていません。ログを確認してください。"+
				"元に戻すには、退避した本体 %s を同じコマンドで入れてください", notRunning, backupHint(res, p))}
	}
	log.Info("[8/8] サービスを起動しました", "services", res.Started)
	return res, nil
}

func backupHint(res *Result, p Plan) string {
	if res.Backup != "" {
		return res.Backup
	}
	return p.Target + ".bak-*"
}

// rename は renameFile（Windows では使用中の間だけ待ち直す。rename_windows.go）。
// 検査で「ディレクトリをまたぐと EXDEV」を再現するために差し替える
// （cmd/watchdog の renameFn と同じ。tmp の下では起こせない）。
var rename = renameFile

// lstat は os.Lstat。検査で「在るか分からない」を作るために差し替える。
var lstat = os.Lstat

// link は os.Link。検査で「hard link を張れない FS」を作るために差し替える。
var link = os.Link

// writable は probeWritable。検査で「読み取り専用」を作るために差し替える
// （検査は root で走ることがあり、root には chmod 0555 が効かない）。
var writable = probeWritable

// probeWritable は dir に実際に書けるかを試す。権限ビットを読むだけでは
// 読み取り専用マウント・SELinux・chattr +i を見分けられない。
func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".install-binary-probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

// keepBackup は target を base の名前で残し、付けた名前を返す。
//
// hard link なら元の実体（inode・SELinux ラベル・所有者）がそのまま残る。
// 張れない FS だけ写す。どちらも同じディレクトリの中なので EXDEV にならない。
//
// **既にある名前は上書きしない。** 同じ秒に 2 回流すと時刻が同じになり、
// 先の回の退避（もとの旧版）を後の回の実体で潰してしまう。
func keepBackup(target, base string) (string, error) {
	return freshName(base, func(name string) error {
		err := link(target, name)
		if err == nil || errors.Is(err, fs.ErrExist) {
			return err
		}
		return copyExecutableTo(target, name, os.O_EXCL)
	})
}

// freshName は base, base-2, base-3 … の順に create を試し、
// 既にある（fs.ErrExist）名前は飛ばして、作れた名前を返す。
func freshName(base string, create func(name string) error) (string, error) {
	for i := 1; i <= 100; i++ {
		name := base
		if i > 1 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		err := create(name)
		if err == nil {
			return name, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return "", fmt.Errorf("%s の空いている名前が見つかりません", base)
}

// copyExecutable は実行可能ビットを立てて中身を写し、fsync してから閉じる。
// **fsync を省くと、電源断のあとに 0 バイトのエージェントが残る**
// （cmd/watchdog の copyExecutable と同じ理由）。
func copyExecutable(src, dst string) error {
	return copyExecutableTo(src, dst, os.O_TRUNC)
}

// copyExecutableTo は copyExecutable の開き方を選べる形。退避には O_EXCL を渡し、
// 既にあるものを潰さない。
func copyExecutableTo(src, dst string, mode int) error {
	in, err := os.Open(src) // #nosec G304 -- 操作者が渡した実体
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|mode, 0o755) // #nosec G302 G304 -- 実行ファイル
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	// O_CREATE のモードは umask に削られるので立て直す。
	return os.Chmod(dst, 0o755) // #nosec G302 -- 実行ファイル
}
