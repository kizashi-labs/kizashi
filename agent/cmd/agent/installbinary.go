package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/installbinary"
	"github.com/edr-platform/agent/internal/updater"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// installBinaryUsage は `edr-agent install-binary` の使い方。
const installBinaryUsage = `使い方: edr-agent install-binary <新しい実体> (--expect-sha256 <hex> | --manifest <release.json>) [オプション]

端末のエージェント実体を手で入れ替えます。次の 8 段を順に行い、どこかで
失敗すれば元に戻します（ハッシュが合わなければ何も変えません）。

  1. sha256 の確認   2. サービス停止   3. 本体の退避（時刻付き）
  4. 入れ替え         5. restorecon（Linux）／権限の引き継ぎ（Windows）
  6. agent.sha256 の更新
  7. 置かれたままの更新（.update-pending など）を dataDir 内へ退避
  8. サービス起動

入れ替え先・設定ファイル・サービスは、サービスの起動コマンドから読みます
（Linux: systemd の ExecStart / Windows: サービスの BinaryPathName /
macOS: /Library/LaunchDaemons/<ラベル>.plist の ProgramArguments）。
Linux・macOS は root、Windows は管理者の PowerShell から実行してください。

終了コード: 0 成功 / 1 何も変えずに中止 / 2 失敗して元に戻した /
            3 元に戻せなかった（手で直す） / 4 入れ替えたがサービスが動いていない
`

// installBinaryOpts は install-binary の引数。
type installBinaryOpts struct {
	source      string
	expect      string
	manifest    string
	manifestSig string
	target      string
	configPath  string
	services    string
	noStart     bool
	settle      time.Duration
}

// parseInstallBinaryArgs は引数を読む。実体のパスはフラグの前でも後でもよい
// （`install-binary ./edr-agent --expect-sha256 …` が手順書の形）。
func parseInstallBinaryArgs(args []string, stderr io.Writer) (installBinaryOpts, error) {
	var o installBinaryOpts
	fs := flag.NewFlagSet("install-binary", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, installBinaryUsage)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.expect, "expect-sha256", "", "新しい実体の sha256（署名済みマニフェストの値）")
	fs.StringVar(&o.manifest, "manifest", "", "署名済み release.json。署名を検証し、実体がこの一覧に載っていることを確かめる")
	fs.StringVar(&o.manifestSig, "manifest-sig", "", "release.json の署名（既定: <manifest>.sig）")
	fs.StringVar(&o.target, "target", "", "入れ替え先（既定: サービスの ExecStart から読む）")
	fs.StringVar(&o.configPath, "config", "", "エージェントの設定ファイル。dataDir はこのディレクトリ（既定: ExecStart から読む）")
	fs.StringVar(&o.services, "service", "", "止めて起こすサービス（カンマ区切り。既定: Linux は edr-watchdog, edr-agent、Windows は EDRWatchdog, EDRAgent、macOS は com.edrplatform.agent, com.kizashi.edr, com.kizashi.edr-agent から探す）")
	fs.BoolVar(&o.noStart, "no-start", false, "最後にサービスを起動しない")
	fs.DurationVar(&o.settle, "settle", 5*time.Second, "起動後、動いているかを確かめるまで待つ時間")

	if err := fs.Parse(args); err != nil {
		return o, err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return o, errors.New("新しい実体のパスを指定してください")
	}
	o.source = rest[0]
	if err := fs.Parse(rest[1:]); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("余分な引数があります: %v", fs.Args())
	}
	if o.expect == "" && o.manifest == "" {
		return o, errors.New("--expect-sha256 か --manifest のどちらかが必要です（照合せずに入れることはしません）")
	}
	if o.manifestSig == "" && o.manifest != "" {
		o.manifestSig = o.manifest + ".sig"
	}
	return o, nil
}

// digestFromManifest は、実体のダイジェストが署名済みマニフェストに
// この OS・アーキテクチャのエージェントとして載っていることを確かめる。
//
// **variant は見ない。** 入れようとしている端末の variant を、このコマンドは
// 知らない（自分が入れ替え対象とは限らない）。代わりにログに出す。
func digestFromManifest(m *updater.ReleaseManifest, digest, goos, arch string) (updater.ReleaseArtifact, error) {
	for _, a := range m.Artifacts {
		d := strings.ToLower(strings.TrimPrefix(a.SHA256, "sha256:"))
		if d == digest && a.Binary == "agent" && a.Platform == goos && a.Arch == arch {
			return a, nil
		}
	}
	return updater.ReleaseArtifact{}, fmt.Errorf(
		"署名済みマニフェスト（版 %s）に、sha256:%s の %s/%s 向けエージェントは載っていません",
		m.Version, digest, goos, arch)
}

// runInstallBinary は `edr-agent install-binary` の本体。終了コードを返す。
//
// **失敗を報告するのはここ 1 か所だけ。** 下の installBinary は失敗を
// *installbinary.Error（端末がどの状態にあるか）として返し、ここでそれを
// 日本語のログと終了コードに変える。
func runInstallBinary(args []string) int {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	err := installBinary(args, log)
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return 0
	}
	ie := &installbinary.Error{Outcome: installbinary.Unchanged, Err: err}
	errors.As(err, &ie)
	log.Error("入れ替えに失敗しました", "result", outcomeLabel(ie.Outcome), "error", ie.Err)
	return int(ie.Outcome)
}

// installBinary は引数を読み、入れ替え先を決め、8 段を流す。
// Run より前の失敗は、どれも端末に触る前なので Unchanged として返す。
func installBinary(args []string, log *slog.Logger) error {
	o, err := parseInstallBinaryArgs(args, os.Stderr)
	if err != nil {
		return fmt.Errorf("引数が正しくありません: %w", err)
	}

	sys, err := newInstallBinarySystem()
	if err != nil {
		return fmt.Errorf("この端末では install-binary を使えません。何も変更していません: %w", err)
	}

	plan, err := resolveInstallPlan(o, sys, runtime.GOOS)
	if err != nil {
		return fmt.Errorf("入れ替え先を決められません。何も変更していません: %w", err)
	}

	if o.manifest != "" {
		got, err := wdupdate.FileSHA256(plan.Source)
		if err != nil {
			return fmt.Errorf("新しい実体を読めません。何も変更していません: %w", err)
		}
		art, err := checkAgainstManifest(o, got)
		if err != nil {
			return fmt.Errorf("署名済みマニフェストと照合できません。何も変更していません: %w", err)
		}
		log.Info("署名済みマニフェストに載っている実体です",
			"file", art.Filename, "variant", art.Variant, "sha256", got)
		plan.ExpectSHA256 = got
	}

	if err := refuseRunningTarget(plan.Target); err != nil {
		return err
	}

	log.Info("エージェントの実体を入れ替えます",
		"source", plan.Source, "target", plan.Target, "data_dir", plan.DataDir, "services", plan.Units)
	res, err := installbinary.Run(plan, installbinary.Options{
		Service: sys.service,
		Relabel: sys.relabel,
		Prepare: sys.prepare,
		NoStart: o.noStart,
		Settle:  o.settle,
		Log:     log,
	})
	if err != nil {
		return err
	}
	log.Info("入れ替えが完了しました",
		"target", plan.Target,
		"backup", res.Backup,
		"set_aside", res.SetAsideDir,
		"moved", res.SetAside,
		"started", res.Started,
		"already_installed", res.AlreadyInstalled)
	return nil
}

func outcomeLabel(o installbinary.Outcome) string {
	switch o {
	case installbinary.Unchanged:
		return "何も変更していません"
	case installbinary.RolledBack:
		return "元に戻しました"
	case installbinary.RollbackFailed:
		return "元に戻せませんでした（手で直してください）"
	case installbinary.NotRunning:
		return "入れ替えましたがサービスが動いていません"
	}
	return "不明"
}

func checkAgainstManifest(o installBinaryOpts, got string) (updater.ReleaseArtifact, error) {
	raw, err := os.ReadFile(o.manifest) // #nosec G304 -- 操作者が渡したパス
	if err != nil {
		return updater.ReleaseArtifact{}, err
	}
	sig, err := os.ReadFile(o.manifestSig) // #nosec G304 -- 同上
	if err != nil {
		return updater.ReleaseArtifact{}, err
	}
	m, err := updater.ParseSignedManifest(raw, sig)
	if err != nil {
		return updater.ReleaseArtifact{}, err
	}
	if o.expect != "" {
		want, err := installbinary.NormalizeDigest(o.expect)
		if err != nil {
			return updater.ReleaseArtifact{}, err
		}
		if want != got {
			return updater.ReleaseArtifact{}, fmt.Errorf("--expect-sha256 (%s) と実体 (%s) が一致しません", want, got)
		}
	}
	return digestFromManifest(m, got, runtime.GOOS, runtime.GOARCH)
}

// installBinarySystem は OS ごとの手当て（サービス・ラベル・unit の読み取り）。
type installBinarySystem struct {
	service installbinary.Service
	relabel func(string) error
	// prepare は写しへ元の実体の属性を移す（Windows の DACL）。nil なら飛ばす。
	prepare func(staged, original string) error
	// show は unit の姿を返す。
	show func(name string) (installbinary.UnitInfo, error)
}

// resolveInstallPlan は引数と unit から Plan を組む。
func resolveInstallPlan(o installBinaryOpts, sys *installBinarySystem, goos string) (installbinary.Plan, error) {
	names := installbinary.CandidateUnits(goos)
	if o.services != "" {
		names = nil
		for _, s := range strings.Split(o.services, ",") {
			if s = strings.TrimSpace(s); s != "" {
				names = append(names, s)
			}
		}
	}
	var units []installbinary.UnitInfo
	for _, n := range names {
		u, err := sys.show(n)
		if err != nil {
			return installbinary.Plan{}, fmt.Errorf("サービス %s を調べられません: %w", n, err)
		}
		units = append(units, u)
	}
	chosen, target, configPath, err := installbinary.Choose(units, goos)
	if err != nil {
		// 両方を明示されていれば、unit から読めなくても進められる。
		if o.target == "" || o.configPath == "" || o.services == "" {
			return installbinary.Plan{}, err
		}
		chosen = names
	}
	if o.target != "" {
		target = o.target
	}
	if o.configPath != "" {
		configPath = o.configPath
	}
	return installbinary.Plan{
		Source:       o.source,
		ExpectSHA256: o.expect,
		Target:       target,
		DataDir:      config.DataDir(configPath),
		Units:        chosen,
	}, nil
}

// refuseRunningTarget は、このコマンド自身が入れ替え先の実体として走っている
// ときに止める。
//
// **Windows では、走っている実行ファイルの上には rename できない。** Linux は
// 古い inode が閉じられるまで残るので問題にならないが、Windows ではサービスを
// 止めた後の入れ替えで必ず失敗する（巻き戻しにはなるが、止めて起こすだけの
// 無駄な一往復になる）。止める前に分かることなので、先に断る。
func refuseRunningTarget(target string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("自分の実行ファイルの場所が分かりません: %w", err)
	}
	return refuseSameFile(exe, target)
}

func refuseSameFile(exe, target string) error {
	a, err := os.Stat(exe)
	if err != nil {
		return fmt.Errorf("自分の実行ファイルを確かめられません: %w", err)
	}
	b, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("入れ替え先を確かめられません: %w", err)
	}
	if os.SameFile(a, b) {
		return fmt.Errorf("入れ替え先 %s そのものから実行しています。何も変更していません。"+
			"新しい実体（または別の場所に写したもの）から実行してください", target)
	}
	return nil
}

// explicitDACL は SDDL の DACL 部分（"D:PAI(A;;FA;;;SY)(A;ID;0x1200a9;;;BU)"）から
// 継承した ACE（フラグに ID を持つもの）を落とし、"D:" から始まる SDDL と、
// 保護されているか（フラグ P）を返す。Windows の copyDACL が使う。
//
// OS に依存しない文字列処理なので、ここに置いて Linux でも検査する。
func explicitDACL(sddl string) (string, bool, error) {
	i := strings.Index(sddl, "D:")
	if i < 0 {
		return "", false, fmt.Errorf("DACL がありません: %q", sddl)
	}
	rest := sddl[i+2:]
	// "D:" の直後、最初の "(" までが DACL のフラグ（P / AI / AR / NO_ACCESS_CONTROL）。
	j := strings.IndexByte(rest, '(')
	flags := rest
	if j >= 0 {
		flags = rest[:j]
	}
	if strings.Contains(flags, "NO_ACCESS_CONTROL") {
		// NULL DACL（誰でも何でもできる）。写すと穴をそのまま広げるので断る。
		return "", false, fmt.Errorf("元の実体の DACL が NULL です（誰でも書き換えられる）。入れ替えの前に権限を直してください")
	}
	protected := strings.Contains(flags, "P")
	var b strings.Builder
	b.WriteString("D:")
	if protected {
		b.WriteString("P")
	}
	if j < 0 {
		return b.String(), protected, nil
	}
	// ACE を括弧の深さで切り出す（条件付き ACE は中に括弧を持ちうる）。
	depth, start := 0, -1
	for k := j; k < len(rest); k++ {
		switch rest[k] {
		case '(':
			if depth == 0 {
				start = k
			}
			depth++
		case ')':
			depth--
			if depth < 0 {
				return "", false, fmt.Errorf("SDDL の括弧が合いません: %q", sddl)
			}
			if depth == 0 {
				ace := rest[start : k+1]
				if !aceInherited(ace) {
					b.WriteString(ace)
				}
			}
		default:
			if depth == 0 {
				// DACL の後ろ（S: など）。DACL だけを求めているので打ち切る。
				return b.String(), protected, nil
			}
		}
	}
	if depth != 0 {
		return "", false, fmt.Errorf("SDDL の括弧が閉じていません: %q", sddl)
	}
	return b.String(), protected, nil
}

// aceInherited は "(A;OICIID;FA;;;SY)" のフラグ欄（2 つ目）に ID があるかを答える。
// フラグは 2 文字ずつの並び（OI, CI, NP, IO, ID, SA, FA）。
func aceInherited(ace string) bool {
	fields := strings.SplitN(strings.Trim(ace, "()"), ";", 3)
	if len(fields) < 2 {
		return false
	}
	f := fields[1]
	for k := 0; k+2 <= len(f); k += 2 {
		if f[k:k+2] == "ID" {
			return true
		}
	}
	return false
}
