package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"
	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/logging"
)

// WatchdogLogName is the file install.ps1 tells the operator to read.
const WatchdogLogName = "watchdog.log"

// setupFileLogger sends the watchdog's log to a file next to the agent's.
//
// **install.ps1 は運用者にこう案内します。**
//
//	Logs:    Get-Content '<InstallDir>\logs\watchdog.log' -Wait -Tail 50
//
// ところが watchdog は stdout にしか書いておらず、**サービスとして動いている
// ときは stdout が捨てられるので、そのファイルは存在しませんでした。**
//
// これは体裁の問題ではありません。**バイナリの入れ替えを行うのは watchdog
// だけ**なので、更新が適用されなかったときに何が起きたのかを知る手段が
// どこにもありませんでした。2026-09-01 に実際にそれで詰まりました ——
// サーバ側のログから
//
//	00:24:48  version=1.3.9  → ダウンロード
//	00:25:26  version=1.3.9  → ダウンロード   ← 入れ替わっていない
//	00:25:58  version=1.4.0
//
// と「1周目のスワップが起きなかった」ことまでは分かるのに、**その理由を持って
// いる唯一のプロセスが何も残していませんでした。**
//
// 置き場所は agent の設定 (`logging.file`) と同じディレクトリです。運用者が
// ログの場所を変えたなら watchdog も一緒に動くのが自然で、install.ps1 の案内
// (`<InstallDir>\logs\watchdog.log`) とも一致します。
//
// ローテーションは agent と同じ実装を使います。**上限のないログを新しく
// 増やしません**（agent 側はそれで 28.1 MB まで伸びていました）。
//
// # 2026-09-16: 「開けた」では足りない
//
// 検証端末 WIN-ENDPOINT-01 で、`C:\Program Files\EDR Agent\logs\` の
// `watchdog.log` と `agent-stderr.log` が**両方とも 0 バイト**という状態が
// 再び出ました。BestEffort への置き換えは入っているので、プロセス内で
// 書けないことはありません（logfile_write_test.go がそれを検査します）。
//
// **噛み合わないのは前提の方でした。「そこにファイルがある」ことは、
// 走っているウォッチドッグがそこへ書いていることの証拠になりません。**
//
//   - 書き先を決めるのは `--config` だけで、端末には配置の異なる複数の
//     インストーラの痕跡が残ります（`C:\Program Files\EDR Agent` を使うのは
//     サーバが配る `installer_handler.go` の版、MSI と install.ps1 は
//     `C:\ProgramData\EDRAgent`）。つまり `logs\` は複数あり得ます。
//   - **インストーラは入れ直しのときログを消しません**（意図どおり）。
//     なので 2026-09-01 の不具合が残した「存在してサイズ 0」は、直った後も
//     そのままそこに在り続けます。
//   - そして**自分がどこへ書いているかを名乗る唯一の行が、その書いている
//     ファイルの中にあります。** 読むファイルを間違えている限り、永久に
//     確かめられません。
//
// 直し方は 3 つです。**(1)** 開いた直後に本当にバイトが載ったかを確かめ、
// **(2)** 載らなければ次の候補（自分の実行ファイルの隣）へ移り、
// **(3)** 決まった書き先を**ログの外**（Windows イベントログ / stderr）で
// 名乗ります。`--log-path` でも同じ答えを引けます。
func setupFileLogger(configFile string) (io.Closer, string) {
	candidates := logDirCandidatesFn(configFile)
	if len(candidates) == 0 {
		announceLogSetup("ウォッチドッグのログの置き場所を決められませんでした（stderr のみ）")
		// 開けなかった・書けなかったときと同じく、JSON で stderr に出します。
		useStderrLogger()
		return nil, ""
	}

	for _, dir := range candidates {
		path := filepath.Join(dir, WatchdogLogName)

		lf, err := logging.NewRotatingFile(path, 0, 0) // 0 は既定値（無制限ではない）
		if err != nil {
			// **この警告を slog へ出しても誰も読めません。** 書き先が無いことを
			// 報せるのに、書き先を使うことはできない。
			announceLogSetup(fmt.Sprintf("ウォッチドッグのログを開けません: %s: %v", path, err))
			continue
		}

		// stdout にも出し続けます。対話起動やコンテナでは、そちらが読まれます。
		// ただし stdout が通常ファイルへリダイレクトされている（launchd の
		// StandardOutPath、systemd の append:）ときは複製しません。誰も回転させない
		// ファイルが watchdog.log と同じ速さで増えるためです（WithStdStream）。
		//
		// **io.MultiWriter ではありません。** MultiWriter は最初のエラーで中断するので、
		// サービス実行で os.Stdout が無効だとファイルに何も書かれません —— 実際
		// watchdog.log が「存在してサイズ 0」になりました (2026-09-01)。
		w := logging.WithStdStream(os.Stdout, lf)
		slog.SetDefault(slog.New(slog.NewJSONHandler(w, nil)))
		slog.Info("ウォッチドッグのログファイルを開きました", "file", path)

		// **開けたことと、書けたことは別です。**
		//
		// BestEffort は設計どおり個別の失敗を握り潰すので、ファイルへの書き込みが
		// 失敗しても誰も気づきません。1 行書いた直後にサイズを見れば、その場で
		// 分かります —— 「存在してサイズ 0」を、起きてから何日も後ではなく
		// 起動の瞬間に捕まえます。
		if err := confirmLogIsWritten(path); err != nil {
			announceLogSetup(fmt.Sprintf("ウォッチドッグのログに書けません: %v", err))
			_ = lf.Close()
			// **差し替えた既定のロガーを戻します。** 戻さないと、全候補がこの形で
			// 終わったとき「stdout と閉じたファイル」に書くロガーが残ります。
			// stdout は捨てられることがある（macOS の .pkg は /dev/null、Windows
			// サービスは無効なハンドル）ので、ログが 1 行も残りません。stderr は
			// launchd の StandardErrorPath・systemd の journal に残ります。
			useStderrLogger()
			continue
		}

		// **書き先をログの外で名乗ります。** ログの中にしか無いと、読むファイルを
		// 間違えている運用者には永久に届きません（2026-09-16 に実測）。
		announceLogSetup("ウォッチドッグのログはここに書いています: " + path)
		return lf, dir
	}

	announceLogSetup("ウォッチドッグのログをどの候補にも使えませんでした: " +
		fmt.Sprint(candidates))
	// 開けなかった候補だけで終わると SetDefault は一度も呼ばれず、Go 既定の
	// テキスト形式のまま残ります。書けなかった候補で終わったとき（JSON）と
	// 形式をそろえます。
	useStderrLogger()
	return nil, ""
}

// useStderrLogger は既定のロガーを stderr に向けます。ファイルを持てなかった
// ときの行き先です（stdout は捨てられる構成があるので使いません）。
func useStderrLogger() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
}

// logDirCandidatesFn は setupFileLogger が使う候補の一覧です。検査が
// 「全候補が書けない」状態を作るために差し替えます（2 番目の候補は実行ファイルの
// 隣なので、本物のままでは検査から塞げません）。
var logDirCandidatesFn = logDirCandidates

// confirmLogIsWritten reports whether the line we just logged actually landed.
//
// **見ているのはサイズだけです。** 中身の検査まで持ち込むと、JSON の書式を
// 変えた日にログが消えます。「1 バイトも載っていない」が捕まえたい状態です。
func confirmLogIsWritten(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s を確認できません: %w", path, err)
	}
	if st.Size() == 0 {
		return fmt.Errorf("%s は 1 行書いた直後も 0 バイトです", path)
	}
	return nil
}

// logDirCandidates lists the directories to try, most preferred first.
//
// 2 番目は**自分の実行ファイルの隣**です。1 番目（設定が指す場所）が読めない・
// 書けない端末でも、ウォッチドッグの実体が置ける場所には書けます。そこは
// 管理者が作った場所なので、%TEMP% のように誰でも先回りできる場所とは違います。
func logDirCandidates(configFile string) []string {
	var dirs []string
	add := func(d string) {
		if d == "" {
			return
		}
		for _, existing := range dirs {
			if existing == d {
				return
			}
		}
		dirs = append(dirs, d)
	}

	add(watchdogLogDir(configFile))

	if self, err := os.Executable(); err == nil {
		add(filepath.Join(filepath.Dir(self), "logs"))
	}
	return dirs
}

// watchdogLogDir picks the directory the agent logs into, falling back to the
// data directory. An empty return means "no file logging" (stdout only).
func watchdogLogDir(configFile string) string {
	// 設定の読み方は最小限にします。**ここで agent と同じ検証を通そうとすると、
	// 設定が不完全な端末で watchdog までログを失います** —— いちばんログが
	// 欲しい状況です。
	var cfg struct {
		Logging struct {
			File string `toml:"file"`
		} `toml:"logging"`
	}
	if _, err := toml.DecodeFile(configFile, &cfg); err == nil && cfg.Logging.File != "" {
		return filepath.Dir(cfg.Logging.File)
	}

	logs := watchdogPreferredLogDir(configFile)
	if logs == "" || logs == "." {
		return ""
	}
	if err := mkdirLogDir(logs, 0o755); err == nil {
		return logs
	}
	// 作れないなら設定の隣へ落とします。ここも駄目なら呼び出し側が
	// 次の候補（自分の実行ファイルの隣）へ降ります。
	return config.DataDir(configFile)
}

// mkdirLogDir は watchdogLogDir がディレクトリを作る関数です。
//
// **検査が作成の可否を差し替えるためにあります。** 本物の MkdirAll のままだと、
// `/var/log/edr` を作れる root と作れない非 root で答えが変わり、規則が一致して
// いるかを環境に関係なく測れません（非 root では常にフォールバックへ落ち、
// root では常に既定へ行く）。
var mkdirLogDir = os.MkdirAll

// watchdogPreferredLogDir is the directory the agent would log into when its
// config does not name a file.
//
// **規則は config.DefaultLogFile 1 つです。** ここで `{dataDir}/logs` と書き直すと、
// agent が設定なしで選ぶ場所と静かにずれます —— UNIX 系では agent が
// `/var/log/edr` を選ぶのに watchdog は `/etc/edr/logs` を見る、という形で。
// **データディレクトリの規則がまさにそれで壊れました**
// (`internal/config/datadir.go`)。
//
// 作成可否を混ぜないので、**権限に関係なく規則そのものを検査できます** ——
// `watchdogLogDir` の方はディレクトリを作れたかで答えが変わるため、非 root の
// CI では「一致するはず」の検査が環境の都合で緑にも赤にもなります。
func watchdogPreferredLogDir(configFile string) string {
	return filepath.Dir(config.DefaultLogFile(configFile))
}

// printLogPaths answers "which file should I read?" without starting anything.
//
// **これが無い間、その問いに答えられるのはログファイル自身だけでした。**
// 読むファイルを間違えているときに、読むファイルの中でしか答えていない、
// というのが 2026-09-16 の詰まり方です。サービスと同じ引数で
//
//	& 'C:\...\edr-watchdog.exe' --config 'C:\...\agent.toml' --log-path
//
// と叩けば、候補が優先順に出ます（1 行目が通常使われる場所）。
// `sc qc EDRWatchdog` の ImagePath から --config をそのまま写してください。
func printLogPaths(configFile string, out io.Writer) {
	dirs := logDirCandidates(configFile)
	if len(dirs) == 0 {
		fmt.Fprintln(out, "ログの置き場所を決められません（stderr のみ）")
		return
	}
	for i, dir := range dirs {
		label := "候補" + fmt.Sprint(i+1)
		if i == 0 {
			label = "通常"
		}
		fmt.Fprintf(out, "%s\t%s\n", label, filepath.Join(dir, WatchdogLogName))
		fmt.Fprintf(out, "%s\t%s\n", label, filepath.Join(dir, AgentOutputName))
	}
}
