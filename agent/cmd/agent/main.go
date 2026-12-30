// EDR Platform Agent - Main Entry Point
//
// Usage:
//
//	edr-agent --config /etc/edr-agent/config.toml
//	edr-agent --version
//	edr-agent --enroll --server https://edr.company.com --token TOKEN
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/edr-platform/agent/internal/agentauth"
	"github.com/edr-platform/agent/internal/agentlock"
	"github.com/edr-platform/agent/internal/cliargs"
	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/cpuprofile"
	"github.com/edr-platform/agent/internal/encryption"
	"github.com/edr-platform/agent/internal/enrollment"
	"github.com/edr-platform/agent/internal/forensics"
	"github.com/edr-platform/agent/internal/hardening"
	"github.com/edr-platform/agent/internal/heartbeat"
	"github.com/edr-platform/agent/internal/integrity"
	"github.com/edr-platform/agent/internal/keyfile"
	"github.com/edr-platform/agent/internal/logging"
	"github.com/edr-platform/agent/internal/protection"
	"github.com/edr-platform/agent/internal/resource"
	"github.com/edr-platform/agent/internal/response"
	"github.com/edr-platform/agent/internal/rulebundle"
	"github.com/edr-platform/agent/internal/scanner"
	"github.com/edr-platform/agent/internal/software"
	"github.com/edr-platform/agent/internal/supervision"
	"github.com/edr-platform/agent/internal/telemetry"
	"github.com/edr-platform/agent/internal/telemetryloss"
	"github.com/edr-platform/agent/internal/transport"
	"github.com/edr-platform/agent/internal/updater"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// version is injected at build time via -ldflags "-X main.version=x.y.z"
var version = "0.1.0"

// agentLock は多重起動を防ぐ排他ロック。**プロセスが終わるまで握り続ける。**
// パッケージ変数に置くのは、ローカル変数のままだと os.File のファイナライザに
// fd を閉じられ、走っている最中にロックが外れうるため。
var agentLock *agentlock.Handle

// scanCancelSentinel is a ScanCommand.Target value that means "cancel the
// in-flight scan" rather than "scan this path". Reusing the existing scan
// command avoids a proto change for the stop action.
const scanCancelSentinel = "__cancel__"

// errScanCancelled is returned by the walk function to abort a scan.
var errScanCancelled = fmt.Errorf("scan cancelled")

// manualScanBudget は手動スキャン 1 回に使う時間の上限です。
//
// **上限が無いと、結果は 1 件も残らないことがある。** 結果は走査が終わって
// 初めてサーバへ送るので、途中で端末が止まる・agent が再起動すると、それまでの
// 一致はメモリと共に消える。2026-12-11 の ENDPOINT-01 では既定の範囲の走査が
// 2 時間 38 分たっても終わらず、端末の停止で一致 75 件が失われた（台帳 P4-21）。
// 上限に達したら止めて、**そこまでの結果を送る**（`timed_out`）。
//
// サーバは結果が届くまで指示（scan）の行を開けて待つ（store.ScanResultDeadline、
// 80 分）。**ここを延ばすなら、そちらも延ばすこと。**
const manualScanBudget = 60 * time.Minute

// manualScanProgressEvery は、走査中に途中経過をログへ出す間隔です。
// 長い走査が「動いている」のか「止まっている」のかを、ログだけで分けるため。
const manualScanProgressEvery = 10 * time.Minute

// scanStopReason は、走査が途中で止まった理由を返します。
// 利用者の停止（parent の取り消し）を、時間切れ（budget の期限）より先に見る ——
// 両方が起きていれば、止めたのは人だからです。止まっていなければ "" を返します。
func scanStopReason(parent, budget context.Context) string {
	switch {
	case parent.Err() != nil:
		return "cancelled"
	case errors.Is(budget.Err(), context.DeadlineExceeded):
		return "timed_out"
	case budget.Err() != nil:
		return "cancelled"
	}
	return ""
}

// scanCanceller serialises scan cancellation. A single agent runs at most one
// scan at a time; starting a new scan supersedes (cancels) any prior one, and a
// stop request cancels the in-flight scan.
type scanCanceller struct {
	mu     sync.Mutex
	cancel context.CancelFunc
}

// begin starts a fresh scan context, cancelling any prior in-flight scan. The
// returned cancel func must be deferred by the caller to release the context; it
// does not clear the global state (the next begin overwrites it), so a stale
// stop() after completion is a harmless no-op.
func (c *scanCanceller) begin() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	if c.cancel != nil {
		c.cancel()
	}
	c.cancel = cancel
	c.mu.Unlock()
	return ctx, cancel
}

// stop cancels the in-flight scan. It returns true if a scan cancel func was
// registered (a scan is, or recently was, running), false if none.
func (c *scanCanceller) stop() bool {
	c.mu.Lock()
	cancel := c.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
		return true
	}
	return false
}

// canceller holds the process-wide running-scan cancellation state.
var canceller scanCanceller

// scanMatch is one YARA hit reported to the server.
type scanMatch struct {
	File   string `json:"file"`
	Rule   string `json:"rule"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
}

// insideDir は path が dir の中（dir 自身を含む）にあるかを返す。
// Windows では大小文字を区別しない（パスの大小は同じファイルを指す）。
func insideDir(path, dir string) bool {
	if dir == "" {
		return false
	}
	d, p := filepath.Clean(dir), filepath.Clean(path)
	if runtime.GOOS == "windows" {
		// Rel は大小を区別するので、揃えてから測る
		d, p = strings.ToLower(d), strings.ToLower(p)
	}
	// Rel が失敗するのは片方だけが相対パスのとき。その場合は「中に無い」が答え
	rel, err := filepath.Rel(d, p)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

// scanFilesWithCancel walks each target path, invoking scanFile for every
// regular file no larger than maxSize, and aborts promptly when ctx is
// cancelled. scanFile returns the file's matches and whether it was successfully
// scanned (counted). Returns the scanned/matched counts, the collected matches,
// and whether the walk was cancelled before completing.
func scanFilesWithCancel(
	ctx context.Context,
	targets []string,
	maxSize int64,
	scanFile func(path string, info os.FileInfo) (matches []scanMatch, counted bool),
) (scanned, matched int, matches []scanMatch, cancelled bool) {
	for _, target := range targets {
		werr := filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
			// Abort promptly when a stop is requested.
			select {
			case <-ctx.Done():
				return errScanCancelled
			default:
			}
			if err != nil || info.IsDir() || info.Size() > maxSize {
				return nil
			}
			ms, counted := scanFile(path, info)
			if !counted {
				return nil
			}
			scanned++
			if len(ms) > 0 {
				matched++
				matches = append(matches, ms...)
			}
			return nil
		})
		if werr == errScanCancelled {
			cancelled = true
			break
		}
	}
	return
}

// updateShutdownGrace は、更新のための停止を待つ上限です。
//
// 通常停止は waitPlatformShutdown(10s) を含むので、それより余裕を持たせます。
const updateShutdownGrace = 30 * time.Second

func main() {
	// 手での入れ替え（installbinary.go）。サービスとしての起動・ログ設定・
	// 設定の読み込みより前に分ける —— 入れ替え対象のサービスを止めて起こす側
	// なので、自分が監視を始めてはいけない。
	if len(os.Args) > 1 && os.Args[1] == "install-binary" {
		os.Exit(runInstallBinary(os.Args[2:]))
	}

	// ─── CLI flags ────────────────────────────────────────────
	var (
		configPath  = flag.String("config", defaultConfigPath(), "設定ファイルのパス")
		showVersion = flag.Bool("version", false, "バージョンを表示")
		enrollMode  = flag.Bool("enroll", false, "エージェント登録モード")
		serverURL   = flag.String("server", "", "EDRサーバーURL (enroll時)")
		enrollToken = flag.String("token", "", "登録トークン (enroll時)")
		// mTLS の ingestion（TLS_ENABLED=true）に登録するときの CA。渡したときだけ
		// TLS で登録し、client_cert / client_key を設定に書く。渡さなければ平文。
		// 以前は URL が https:// かどうかで決めていたが、REST が https でも
		// ingestion が平文の構成（既定の compose）では、それで繋がらなくなっていた。
		enrollCACert = flag.String("ca-cert", "", "mTLS の ingestion に登録するときの CA 証明書 (enroll時)")

		// Uninstall protection. The uninstall scripts call this and refuse to
		// remove anything unless it exits 0. Password comes from
		// EDR_UNINSTALL_PASSWORD or stdin — never an argument, which would put
		// it in the process list for the duration of the key derivation.
		verifyUninstall = flag.Bool("verify-uninstall", false,
			"アンインストールパスワードを検証して終了 (0=許可 2=拒否 3=判定不能)")

		// First-run config generation, called by the OS packages (MSI custom
		// action / deb+rpm postinstall / macOS pkg postinstall). Refuses to
		// overwrite an existing config, so packages can call it unconditionally.
		writeConfig = flag.Bool("write-config", false,
			"初回設定ファイルを生成して終了 (既存ファイルがあれば何もしない)")
		// -write-config の取り込み口の接続（台帳 P1-13）。既定は mTLS で、CA は
		// -ca-cert（enroll と共用）か EDR_CA_CERT_PATH、トークンは -token か
		// EDR_ENROLLMENT_TOKEN。
		writeCAFingerprint = flag.String("ca-fingerprint", "", "CA 証明書の SHA-256 指紋 (write-config時。EDR_CA_FINGERPRINT)")
		writeIngestionTLS  = flag.String("ingestion-tls", "", "1=mTLS（既定）/ 0=平文 (write-config時。EDR_INGESTION_TLS)")
		// トークンをファイルで渡す（MSI 用。コマンド行は MSI のログに残る）。
		writeTokenFile = flag.String("token-file", "", "登録トークンを置いたファイル (write-config時。EDR_ENROLLMENT_TOKEN_FILE)")

		// Standalone memory-scan cost measurement (#511). Needs no config or
		// enrollment and sends no events, so it can be run on any host — including
		// alongside an installed agent — to check what the scanner costs there.
		memscanBench    = flag.Int("memscan-bench", 0, "メモリスキャン負荷計測: 指定周回だけ実行して終了 (#511検証用)")
		memscanBenchInt = flag.Duration("memscan-bench-interval", 0, "計測時の周回間隔 (例 60s。既定0は連続実行)")
		memscanBenchSD  = flag.Bool("memscan-bench-sedebug", false, "計測時にSeDebugPrivilegeを有効化 (本番エージェント相当の対象範囲)")
		memscanBenchV   = flag.Bool("memscan-bench-verbose", false, "計測時に毎周期の送信対象findingを一覧表示")
	)
	flag.Parse()

	// 知らない引数（この版に無いサブコマンドなど）を黙って捨てて起動しない
	// （internal/cliargs）。サービスとしての起動やログ設定より前に止める。
	if err := cliargs.Reject("edr-agent", flag.Args(), "install-binary"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	// ─── Context + signal handling ────────────────────────────
	// Created early so Windows SCM can be registered before the
	// 30-second startup timeout expires.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		slog.Info("シャットダウンシグナルを受信しました", "signal", sig)
		cancel()
	}()

	// Windows: register with SCM before heavy initialization
	// 判定に失敗しても起動は続ける（対話起動かもしれない）が、**黙っては続けない**。
	// ここが記録されないと、サービスとして起動されたのに SCM へ名乗れて
	// いない状態が、そのまま「起動しない」としてだけ現れる。
	if err := startWindowsServiceIfNeeded(cancel); err != nil {
		slog.Warn("[service] Windows サービス登録の判定に失敗しました", "error", err)
	}

	if *showVersion {
		fmt.Printf("edr-agent v%s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		os.Exit(0)
	}

	// Before logging setup and any collector initialisation: this mode answers
	// one question and exits, and must not start monitoring on a host that is
	// being decommissioned.
	if *verifyUninstall {
		os.Exit(runVerifyUninstall(*configPath))
	}

	if *writeConfig {
		os.Exit(runWriteConfig(*configPath, writeConfigOpts{
			ServerURL:     *serverURL,
			Token:         *enrollToken,
			TokenFile:     *writeTokenFile,
			CACert:        *enrollCACert,
			CAFingerprint: *writeCAFingerprint,
			IngestionTLS:  *writeIngestionTLS,
		}.withEnv()))
	}

	// ─── Logging setup ────────────────────────────────────────
	var logger *slog.Logger
	logger = slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	// Measure-only mode (#511): run the memory scanner N times, print
	// the cost, exit. Placed before config load so it works on a host with no
	// agent config and no server.
	if *memscanBench > 0 {
		runMemscanBench(*memscanBench, *memscanBenchInt, *memscanBenchSD, *memscanBenchV)
		os.Exit(0)
	}

	slog.Info("EDR Agent を起動中",
		"version", version,
		"os", runtime.GOOS,
		"arch", runtime.GOARCH,
	)

	// ─── Load Config ──────────────────────────────────────────
	cfgMgr := config.NewManager(*configPath)
	if err := cfgMgr.Load(); err != nil {
		if *enrollMode {
			// Config doesn't exist yet during enrollment - OK
			slog.Warn("設定ファイルが見つかりません", "path", *configPath)
		} else {
			slog.Error("設定の読み込みに失敗しました", "error", err)
			os.Exit(1)
		}
	}

	// ─── Enrollment mode ──────────────────────────────────────
	if *enrollMode {
		if *serverURL == "" || *enrollToken == "" {
			slog.Error("--server と --token が必要です")
			os.Exit(1)
		}
		var existing *config.Config
		if _, statErr := os.Stat(*configPath); statErr == nil {
			existing = cfgMgr.Get()
		}
		if err := runEnrollment(enrollOptions{
			serverURL:  *serverURL,
			token:      *enrollToken,
			configPath: *configPath,
			caCert:     *enrollCACert,
			existing:   existing,
		}); err != nil {
			slog.Error("登録に失敗しました", "error", err)
			os.Exit(1)
		}
		slog.Info("登録が完了しました")
		return
	}

	// 手で置かれた鍵（インストーラを通らない置き場所）は、Windows ではディレクトリの
	// ACL を継承して誰にでも読めることがある。起動のたびに確かめ、広ければ絞る
	// （keyfile.Audit。これから登録して書く鍵は keyfile.WriteAtomic が最初から絞る）。
	if err := keyfile.Audit(cfgMgr.Get().Server.ClientKey); err != nil {
		slog.Warn("mTLS の秘密鍵", "path", cfgMgr.Get().Server.ClientKey, "error", err)
	}

	cfg := cfgMgr.Get()

	// REST 用の秘密値（agent.token）。無ければ空のまま動き、移行モードの
	// サーバがハートビートで発行したものを保存します。読めないのは権限や
	// 破損で、そのままでは REST が 401 になるので大きく出します。
	if err := agentauth.Init(*configPath); err != nil {
		slog.Error("REST の秘密値を読み込めませんでした", "error", err)
	}
	// 秘密値も鍵と同じく、既に置かれたものが誰にでも読める形なら絞る
	// （以前の版は Windows で置き場所の ACL を継承させていた）。
	if err := keyfile.Audit(agentauth.PathFor(*configPath)); err != nil {
		slog.Warn("REST の秘密値（agent.token）", "path", agentauth.PathFor(*configPath), "error", err)
	}

	// ─── Reinitialize logger with config settings ─────────────
	// The initial logger (above) writes to stdout only.
	// Once config is loaded, redirect to the configured log file (+ stdout).
	// Use bestEffortWriter so that a failed stdout write (e.g. Windows service)
	// does not prevent the file from being written.
	// **max_size_mb / max_backups は、ここが読むまで誰も読んでいませんでした。**
	// 設定にもテンプレートにもある値が素通しで、ログは O_APPEND で無限に伸びて
	// いました（検証端末で 28.1 MB / 数か月稼働）。logging.RotatingFile が
	// その 2 つを実際に効かせます。
	//
	// # ファイルを持たないことは、黙って起きてはいけません
	//
	// `config.Manager.Load` は `logging.file` が書かれていなければ既定値
	// (`config.DefaultLogFile`。Windows は `{設定のディレクトリ}\logs\agent.log`、
	// それ以外は `/var/log/edr/agent.log`) を埋めるので、ここで空なのは**運用者が
	// `file = ""` と明示的に書いた場合だけ**です。それは選択なので尊重しますが、
	// 黙りはしません —— ログの唯一の経路がウォッチドッグの stdout 捕捉だけに
	// なり、そこが壊れると全部消えます（2026-09-16 に実測、#1191）。
	//
	// 開けなかった場合も同じです。**`err == nil` だけを見ていたので、開けない
	// 端末は「設定はあるのに何も書かない」状態で無言でした。**
	if cfg.Logging.File == "" {
		slog.Warn("ログファイルを持たずに起動します（logging.file が空）。"+
			"エージェントのログは stdout にしか残らず、ウォッチドッグが"+
			"捕捉している間だけ保存されます",
			"config", *configPath)
	} else if lf, err := logging.NewRotatingFile(cfg.Logging.File, cfg.Logging.MaxSizeMB, cfg.Logging.MaxBackups); err != nil {
		slog.Warn("ログファイルを開けないため stdout だけに書きます",
			"file", cfg.Logging.File, "error", err)
	} else {
		level := slog.LevelInfo
		switch cfg.Logging.Level {
		case "debug":
			level = slog.LevelDebug
		case "warn":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		}
		w := agentLogWriter(lf, supervision.Detect().State)
		logger = slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
		slog.SetDefault(logger)
		slog.Info("ファイルロガーを初期化しました", "file", cfg.Logging.File,
			"max_size_mb", cfg.Logging.MaxSizeMB, "max_backups", cfg.Logging.MaxBackups)
	}

	// ─── Self-integrity check ──────────────────────────────────
	// The result is kept rather than only logged: the gRPC client does not exist
	// yet at this point, so the finding is handed to runTamperSelfProtect below,
	// which reports it once the transport is up. This is the only check that spans
	// a restart — the monitor's baseline is taken in memory at start, so a binary
	// swapped while the agent was down is invisible to it and visible here.
	// **watchdog と同じ規則を共有します。** ここと watchdog で別々に決めていた
	// ために、updater の書き先と watchdog の読み先が食い違っていました。
	dataDir := config.DataDir(*configPath)

	// ─── 多重起動の防止 ────────────────────────────────────────
	// **この端末で edr-agent は 1 つだけ。**
	//
	// 2026-09-16 に実機で 2 つ走った（監督者を殺された旧ウォッチドッグの子が
	// 生き残り、SCM が起こした新ウォッチドッグがもう 1 つ起こした）。同じ
	// エージェント ID で送るのでイベントとハートビートが二重になり、孤児には
	// 自己更新も届かない。経緯は internal/agentlock のパッケージ説明にある。
	//
	// 通常はウォッチドッグが起動時に孤児を止めているので、ここは**最後の砦**
	// である。ここで弾かれたらウォッチドッグの引き取りが働かなかったという
	// ことなので、黙って続けず終了する（ウォッチドッグがバックオフ付きで
	// 起こし直し、その起動ではロックが空いている）。
	lockHandle, lockErr := agentlock.Acquire(dataDir)
	// **握れたものは、エラーが並んで返っていても必ず持ち続ける。**
	// Acquire は「ロックは取れたが記録が書けない」場合に両方を返す。ここで
	// 取りこぼすと os.File のファイナライザが fd を閉じ、走っている最中に
	// ロックが外れる。解放はプロセスの終了で OS が行うので、明示的な
	// Release はしない（os.Exit で defer は飛ぶ）。
	agentLock = lockHandle
	switch {
	case errors.Is(lockErr, agentlock.ErrHeld):
		holder, _, _ := agentlock.Peek(dataDir)
		pid := 0
		if holder != nil {
			pid = holder.PID
		}
		slog.Error("別の edr-agent が既に実行中です。二重に起動しません",
			"lock", agentlock.Path(dataDir), "running_pid", pid)
		os.Exit(1)
	case lockErr != nil:
		// ロックの置き場に触れない（読み取り専用マウント等）か、記録だけが
		// 書けなかった。多重起動の防止は弱くなるが、**それだけを理由に監視を
		// 止めるのは割に合わない。**
		slog.Warn("多重起動ロックに問題があります。多重起動の防止は不完全な状態で続行します",
			"lock", agentlock.Path(dataDir), "error", lockErr)
	}

	// ─── 初回登録（インストーラが残した enrollment.token）────────
	// **報告を送り始める前に済ませる。** install.ps1 / install.sh はトークンを
	// 置くだけで、以前は誰も読んでいなかった。未登録の端末はハートビートが
	// agents 行を作るまで行が無く、先に届いたハードニング・ソフトウェア・
	// 暗号化の報告が 500 になっていた（2026-09-26 実測）。多重起動ロックの
	// 後に置くのは、2 つの起動が同時に登録しないため。
	// 失敗しても監視は止めない（ハートビートで従来どおり見える）。トークンは
	// 残るので、次の起動でやり直す。
	{
		hostname, _ := os.Hostname()
		if cfg.Agent.Hostname != "" {
			hostname = cfg.Agent.Hostname
		}
		host := enrollment.HostInfo{
			Hostname:  hostname,
			OSType:    runtime.GOOS,
			OSVersion: osVersionString(),
			IPs:       getLocalIPs(),
		}
		enrollCfg := cfg
		attempt := func(c context.Context) (enrollment.Result, error) {
			ac, acancel := context.WithTimeout(c, 60*time.Second)
			defer acancel()
			return enrollment.Run(ac, *configPath, enrollCfg, host, transport.Enroll)
		}
		res, err := attempt(ctx)
		switch {
		case err != nil:
			slog.Warn("初回登録に失敗しました。監視は続け、裏でやり直します",
				"agent_id", cfg.Agent.ID, "error", err)
			// 再試行で証明書が置かれれば、インストーラが client_cert /
			// client_key を書いてある限り、再接続ループが次の試行で拾う。
			// 設定の書き換えが要った場合（ID が変わった・client_cert が
			// 未設定だった）だけは、動いている接続に反映できないので**自分で
			// 再起動する**（handleBackgroundEnrollment）。やり方は更新経路と同じ:
			// root ctx を cancel して通常の停止経路を通し、ウォッチドッグに
			// 起こし直させる。停止が終わらなければ上限で強制終了する。
			// 再試行は同じ enrollment.Run を呼ぶので、保存済みの agent.key を
			// 使い回す（LoadOrCreateKey）。
			restartForNewConfig := func() {
				cancel()
				go func() {
					time.Sleep(updateShutdownGrace)
					slog.Warn("正常停止が終わりません。強制終了します（ETW セッションが残る可能性があります）",
						"grace", updateShutdownGrace.String(), "reason", "enrollment")
					os.Exit(0)
				}()
			}
			go func() {
				handleBackgroundEnrollment(enrollment.RetryUntilEnrolled(ctx, attempt), restartForNewConfig)
			}()
		case res.Outcome == enrollment.Enrolled:
			slog.Info("登録トークンで初回登録しました", "agent_id", res.AgentID,
				"id_changed", res.IDChanged, "config_changed", res.ConfigChanged)
		case res.Outcome == enrollment.AlreadyEnrolled:
			slog.Info("登録済みのため登録トークンを破棄しました", "agent_id", cfg.Agent.ID)
		}
		// 新しい ID、または mTLS 用の client_cert / client_key を書いたら、
		// 以降の接続がそれを使うよう読み直す。
		if err == nil && res.ConfigChanged {
			if err := cfgMgr.Load(); err != nil {
				slog.Error("登録後の設定の再読み込みに失敗しました", "error", err)
				os.Exit(1)
			}
			cfg = cfgMgr.Get()
		}
	}

	// 署名済みルールバンドルの受け手（台帳 P4-21、設計 3-4）。
	//
	// **検証に通ったものだけ**を使い、落ちたときは前の版で走り続ける。
	// 起動直後はディスクの控えを読む（サーバに繋がる前でも前回のルールで
	// 走れる。読むときにもう一度検証する）。
	//
	// **常時の走査（メモリ走査）にも載せる。** 以前は Sync / LoadFromDisk に
	// 受け手を渡しておらず、検証したルールは手動スキャンでしか使われて
	// いなかった。メモリ走査が使うのは `memory` の印があるルールだけ
	// （memoryRuleSet）。
	memRules := newMemoryRuleSet()
	ruleBundle := &rulebundle.Client{
		ServerURL: cfg.Server.URL,
		AgentID:   cfg.Agent.ID,
		StateDir:  filepath.Join(dataDir, "rules"),
		Auth:      agentauth.Apply,
	}
	ruleBundle.Load()
	if err := ruleBundle.LoadFromDisk(memRules); err != nil {
		slog.Info("保存済みのルールバンドルはありません（サーバから取得します）", "error", err)
	} else {
		slog.Info("保存済みのルールバンドルを読みました", "version", ruleBundle.CurrentVersion())
	}

	startupIntegrityErr := integrity.Check(dataDir)
	if startupIntegrityErr != nil {
		slog.Error("バイナリ整合性チェックに失敗しました。エージェントが改ざんされた可能性があります",
			"error", startupIntegrityErr)
		// Continue running but flag as potentially tampered.
		// In a production hardened build you would os.Exit(1) here.
	}

	// ─── Resource monitor ─────────────────────────────────────
	// ★The ceiling a policy set is restored from disk. apply_policy is sent
	// once, when an operator assigns the policy — nothing replays it and there
	// is no endpoint to fetch it from — so without this the operator's value
	// would silently revert to the built-in default at the next restart, and
	// the updater restarts the agent on every version it applies (this
	// endpoint took three in one day on 2026-11-20). See memlimit_store.go.
	// ★★The throttle always starts at the built-in default and a saved ceiling
	// goes through the SAME validated path as a live policy push.
	//
	// It must not be handed to resource.New directly. New() validates nothing,
	// and a saved value can be one the throttle REFUSED: the server's own
	// validation allows 64MB, SetMemLimitMB refuses it (below MinMemoryLimitMB,
	// which exists because the agent resides at 103-110MB), and an earlier
	// version of this code still wrote the refused request into policy.json.
	// Restoring it unvalidated would make a refused ceiling active after the
	// next restart — reinstating, through the save path, exactly the forced-GC
	// loop the floor was added to prevent (#1994, section 31-5-1).
	throttle := resource.New(resource.DefaultMaxMemoryMB)

	savedPolicy, hasSavedPolicy := config.LoadPolicyModules(dataDir)
	switch {
	case hasSavedPolicy && savedPolicy.MemLimitMB > 0:
		applyPolicyMemLimit(throttle, dataDir, savedPolicy.MemLimitMB)
	default:
		// The separate mem-limit file is the fallback for an endpoint that
		// wrote it under 1.4.51, before the whole policy was saved.
		if saved, ok := resource.LoadMemLimitMB(dataDir); ok {
			applyPolicyMemLimit(throttle, dataDir, int(saved))
		}
	}

	// ★★The assigned policy's toggles are restored here, before any collector
	// is built. Without this the endpoint started from the config file every
	// time: the admin screen said "DNS 監視: on" while the endpoint collected
	// nothing, and the only place that could have said so — this log line —
	// did not exist. See config/policystore.go.
	if hasSavedPolicy {
		cfgMgr.ApplyPolicyModules(savedPolicy)
		// ★★cfg must be re-read. It was taken from cfgMgr.Get() far above, and
		// ApplyPolicyModules replaces the Manager's config with a new copy —
		// the local pointer still addresses the pre-policy one. Everything that
		// decides which collectors run reads THIS variable (buildCollectors,
		// and the network/DNS conditions further down), so without the refresh
		// the endpoint would start collectors from the file while this very log
		// line claimed the policy was applied. That is the defect this whole
		// change is about, one scope deeper.
		cfg = cfgMgr.Get()
		slog.Info("控えたポリシーを適用しました（再起動前に割り当てられていたもの）",
			"policy", savedPolicy.PolicyID,
			"network", savedPolicy.Network, "dns", savedPolicy.DNS)
	}

	// ★max_events_per_second is accepted and NOT enforced. It was a token
	// bucket nothing drew from, removed in order 30 — and the measurement says
	// the value could not have meant what it says: a 1ms Go ticker on Windows
	// delivers 18-59% of its nominal rate, so "1000/s" would have been
	// ~180-590/s, against a measured burst of 7,890-8,165 file events/s.
	// Say so rather than letting the key imply a limit that never existed.
	// Debt ledger P5-38; measurement in
	// docs/results/live-20261008-windows-file-actor-shelf-overflow.md s24/s27.
	if cfg.Collection.MaxEventsPerSecond > 0 {
		slog.Warn("設定の max_events_per_second は受け取りますが、件数の制限は行いません（上限の実装は順 30 で撤去しました）",
			"max_events_per_second", cfg.Collection.MaxEventsPerSecond)
	}

	// ─── Build platform-specific components ───────────────────
	isolation, procMgr, quarantine := buildPlatformComponents(cfg)

	// ─── Offline buffer (AES-256-GCM encrypted) ───────────────
	bufDir := filepath.Join(cfg.Quarantine.Dir, "buffer")
	// 退避バッファの鍵。**agent ID からの導出をやめ、乱数にしました。**
	//
	// 導出していた間、鍵は `SHA256("edr-agent-buffer-key-v1:" + agentID)` で、
	// 材料の agent ID は同じディスクの config.toml に平文（0640、Windows では
	// ACL 継承）、コンソールの端末一覧にも出て、取り込み口 9091 は平文でした。
	// **公開情報から鍵を再現できたので、「保存時のデータを守る」はほぼ成立して
	// いませんでした。**
	//
	// 置き場所が quarantine.dir の直下なのは、**両方の unit で書ける唯一の場所**
	// だからです（/etc は ProtectSystem=full で読み取り専用。config.DefaultQuarantineDir
	// の注記を参照）。buffer/ の中ではなく兄弟に置きます。
	bufKeyPath := filepath.Join(cfg.Quarantine.Dir, "buffer.key")
	bufKey, err := keyfile.LoadOrCreateRandom(bufKeyPath, 32)
	if err != nil {
		slog.Error("退避バッファの鍵を用意できません", "path", bufKeyPath, "error", err)
		os.Exit(1)
	}
	// 古い鍵は**復号にだけ**渡します。これが無いと、更新した瞬間に未送信の
	// 退避データが全部読めなくなります。古い segment が掃けたあとは不要です。
	legacyBufKey := deriveBufferKey(cfg.Agent.ID)
	buf, err := transport.NewEncryptedRingBufferWithLegacy(bufDir,
		cfg.Collection.LocalBufferSizeMB, bufKey, legacyBufKey)
	if err != nil {
		slog.Error("バッファの初期化に失敗しました", "error", err)
		os.Exit(1)
	}

	// ─── gRPC client ──────────────────────────────────────────
	// ack の送信先は grpcClient だが、grpcClient はコマンドハンドラで executor を
	// 参照するため相互に必要になる。間に薄い転送を挟んで循環を解く。
	ackSender := &deferredAckSender{}
	executor := response.NewExecutor(
		isolation, procMgr, quarantine,
		cfg.Agent.ID, cfg.Server.URL,
		ackSender, // 下で grpcClient を代入する
	)
	// gRPC の送り先が server.url と別のホスト（server.grpc_address）なら、
	// 隔離中もそこへの経路を残す。
	executor.SetGRPCHost(transport.GRPCHost(cfg))

	var grpcClient *transport.GRPCClient
	grpcClient = transport.NewGRPCClient(cfg, buf, func(cmd *transport.ServerCommand) {
		ctx := context.Background()
		switch cmd.Type {
		case transport.CmdIsolate:
			if c, ok := cmd.Payload.(response.IsolateCmd); ok {
				executor.Isolate(ctx, c)
			}
		case transport.CmdUnisolate:
			if c, ok := cmd.Payload.(response.UnisolateCmd); ok {
				executor.Unisolate(ctx, c)
			}
		case transport.CmdKillProcess:
			if c, ok := cmd.Payload.(response.KillProcessCmd); ok {
				executor.KillProcess(ctx, c)
			}
		case transport.CmdQuarantineFile:
			if c, ok := cmd.Payload.(response.QuarantineFileCmd); ok {
				executor.QuarantineFile(ctx, c)
			}
		case transport.CmdRulesAvailable:
			if c, ok := cmd.Payload.(transport.RulesAvailableCmd); ok {
				// **引きに行く。** コマンドは版しか運んでいない。
				if err := ruleBundle.Sync(ctx, c.RuleBundleVersion, memRules); err != nil {
					// 失敗しても前の版のまま走り続ける。検知は止めない。
					slog.Warn("[rules] 新しいルールバンドルを取り込めませんでした"+
						"（前の版のまま続けます）",
						"告げられた版", c.RuleBundleVersion,
						"いまの版", ruleBundle.CurrentVersion(), "error", err)
				}
			}
		case transport.CmdApplyPolicy:
			if c, ok := cmd.Payload.(transport.ApplyPolicyCmd); ok {
				applyServerPolicy(cfgMgr, throttle, dataDir, c)
			}
		case transport.CmdRestoreFile:
			if c, ok := cmd.Payload.(response.RestoreFileCmd); ok {
				executor.RestoreFile(ctx, c)
			}
		case transport.CmdScan:
			if payload, ok := cmd.Payload.(transport.ScanCmd); ok {
				// Cancel sentinel: stop the in-flight scan instead of starting one.
				if payload.Target == scanCancelSentinel {
					if canceller.stop() {
						slog.Info("[scan] スキャン停止要求を受信しました")
					} else {
						slog.Info("[scan] 停止要求を受信しましたが、実行中のスキャンはありません")
					}
					break
				}
				go func(p transport.ScanCmd) {
					// Register this scan, superseding any prior one; release on exit.
					scanCtx, release := canceller.begin()
					defer release()
					s := scanner.NewYARAScanner()
					// Built-in rules — always available for testing
					_ = s.LoadRules(`rule EICAR_Test {
    meta:
        description = "EICAR Anti-Virus Test File"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        any of them
}`)
					// Load the operator's enabled YARA rules (distributed by the
					// server) on top of the built-in test rules, so scans use the
					// curated rule set rather than only EICAR/test markers.
					// **署名付きのバンドルだけを使う。**
					//
					// 署名も版も無い旧経路（GET /agents/:id/yara-rules）は
					// 2026-12-07 に畳んだ（台帳 P4-21。サーバは 410 を返す）。
					// 検証済みの控えが無ければ、組み込みルールだけで走り、
					// そのことを下の case ferr != nil がはっきり言う。
					content, ferr := ruleBundle.RuleTextForScan()
					if ferr != nil {
						ferr = fmt.Errorf("検証済みの署名付きルールバンドルがありません"+
							"（サーバが rules_available を押すか、次のポーリングで入ります）: %w", ferr)
					} else {
						slog.Info("[scan] 署名済みルールバンドルを使います",
							"version", ruleBundle.CurrentVersion())
					}
					switch {
					case ferr != nil:
						// **これは「検出0件」とは違います。** 組み込みの
						// EICAR 判定だけで走るので、キュレートされたルールで
						// 調べた結果ではありません。
						slog.Error("[scan] サーバのYARAルールを積めませんでした。"+
							"組み込みルールのみでスキャンします。"+
							"この結果は「ルール一式で調べて何も無かった」ではありません",
							"error", ferr)
					case content == "":
						slog.Info("[scan] サーバに有効なYARAルールがありません。" +
							"組み込みルールのみでスキャンします")
					default:
						if err := s.LoadRules(content); err != nil {
							slog.Warn("[scan] サーバYARAルールのロードに一部失敗しました", "error", err)
						}
					}
					// 走査器が評価できないルール（モジュール・for・未定義のルール参照…）は
					// 読み込まずに数える。以前は読めない条件を「一致」に倒していて、
					// 188 ファイルの全部に同じ 18 本が一致した（2026-12-06、RHEL 検証端末）。
					// **読み込まなかった本は、この走査では調べていない。** 件数を結果に載せる。
					skippedRules := s.Skipped()
					if len(skippedRules) > 0 {
						examples := make([]string, 0, 5)
						for i, sk := range skippedRules {
							if i >= 5 {
								break
							}
							examples = append(examples, sk.Name+": "+sk.Reason)
						}
						slog.Warn("[scan] 走査器が評価できないYARAルールを読み込みませんでした（このルールでは調べていません）",
							"skipped", len(skippedRules), "loaded", s.RuleCount(), "examples", examples)
					}
					var scanTargets []string
					if p.Target != "" {
						scanTargets = []string{p.Target}
					} else if runtime.GOOS == "windows" {
						scanTargets = []string{
							`C:\Users`, `C:\temp`, `C:\Windows\Temp`, `C:\ProgramData`,
						}
					} else {
						scanTargets = []string{"/tmp", "/home", "/var/tmp"}
					}
					slog.Info("[scan] YARAスキャンを開始します", "targets", scanTargets, "rules", s.RuleCount(),
						"budget", manualScanBudget)
					budgetCtx, budgetCancel := context.WithTimeout(scanCtx, manualScanBudget)
					defer budgetCancel()
					scanStart := time.Now()
					lastProgress := scanStart
					var seen, hits int
					scanned, matched, allMatches, cancelled := scanFilesWithCancel(
						budgetCtx, scanTargets, 64*1024*1024,
						func(path string, info os.FileInfo) ([]scanMatch, bool) {
							seen++
							if now := time.Now(); now.Sub(lastProgress) >= manualScanProgressEvery {
								lastProgress = now
								slog.Info("[scan] 走査中です",
									"elapsed", now.Sub(scanStart).Round(time.Second),
									"files", seen, "matches", hits, "path", path)
							}
							// 自分のルール一式（rules.json）は走査しない。ルールの文字列を
							// そのまま含むので、一式のほぼ全部がそこに一致する（2026-12-09
							// の実測で 1,228 本中 542 本が一式のファイルだけに一致した）。
							// Windows の既定の走査先 C:\ProgramData の下に dataDir を置く
							// 端末（install.ps1 の既定）では、既定の手動スキャンで起きる。
							if insideDir(path, ruleBundle.StateDir) {
								return nil, false
							}
							matches, err := s.ScanFile(path)
							if err != nil {
								return nil, false
							}
							if len(matches) == 0 {
								return nil, true
							}
							// Compute the file hash once per matched file even if
							// multiple rules fire on it — gives the server a stable
							// IOC for blocklist lookup and dashboard correlation.
							hits += len(matches)
							hash := hashFileSHA256(path)
							out := make([]scanMatch, 0, len(matches))
							for _, m := range matches {
								slog.Warn("[scan] YARA一致を検出しました",
									"file", path, "rule", m.RuleName, "sha256", hash)
								out = append(out, scanMatch{
									File:   path,
									Rule:   m.RuleName,
									SHA256: hash,
									Size:   info.Size(),
								})
							}
							return out, true
						})
					stopReason := ""
					if cancelled {
						stopReason = scanStopReason(scanCtx, budgetCtx)
					}
					timedOut := stopReason == "timed_out"
					switch {
					case timedOut:
						// **ここまでの結果は送る。** 走査していない範囲が残るので、
						// 「何も無かった」とは読まないこと（サーバは timed_out を残す）。
						slog.Warn("[scan] 時間の上限に達したので止めました。ここまでの結果を送ります",
							"budget", manualScanBudget, "targets", scanTargets,
							"scanned", scanned, "matched", matched)
					case cancelled:
						slog.Info("[scan] スキャンが停止されました",
							"targets", scanTargets, "scanned", scanned, "matched", matched)
					default:
						slog.Info("[scan] スキャンが完了しました",
							"targets", scanTargets, "scanned", scanned, "matched", matched)
					}

					// Report results back to the server with a bounded, retried POST.
					// The previous plain http.Post had no timeout and no retry, so a
					// hung connection blocked this goroutine forever and a single
					// transient failure silently dropped the scan_result — the UI
					// then showed the scan stuck with no result (observed on the
					// verification EC2). A timeout + bounded retry + explicit error
					// log fixes the silent loss and surfaces the real cause.
					reportURL := fmt.Sprintf("%s/api/v1/agents/%s/scan-results", cfg.Server.URL, cfg.Agent.ID)
					body, _ := json.Marshal(map[string]interface{}{
						"target":  strings.Join(scanTargets, ","),
						"scanned": scanned,
						"matched": matched,
						"matches": allMatches,
						// 時間切れも cancelled=true で送る。timed_out を知らない古いサーバが
						// 途中までの走査を success と記録しないように。
						"cancelled":    cancelled,
						"timed_out":    timedOut,
						"duration_sec": int(time.Since(scanStart).Seconds()),
						// 読み込んだ本数と、評価できずに読み込まなかった本数。
						// サーバは scan_result の details に残す（送らない古い agent とは区別される）。
						"rules_loaded":  s.RuleCount(),
						"rules_skipped": len(skippedRules),
					})
					client := &http.Client{Timeout: 30 * time.Second}
					reported := false
					for attempt := 1; attempt <= 4; attempt++ {
						// 端末の秘密値 (X-Agent-Token) を載せるため、Post ではなく
						// 要求を組んで送ります。組めない失敗も下の再試行と記録に流します。
						var resp *http.Response
						req, err := http.NewRequest(http.MethodPost, reportURL, bytes.NewReader(body))
						if err == nil {
							req.Header.Set("Content-Type", "application/json")
							agentauth.Apply(req)
							resp, err = client.Do(req)
						}
						if err == nil {
							code := resp.StatusCode
							resp.Body.Close()
							if code < 400 {
								slog.Info("[scan] 結果をサーバーに送信しました",
									"scanned", scanned, "matched", matched, "attempt", attempt)
								reported = true
								break
							}
							err = fmt.Errorf("HTTP %d", code)
						}
						slog.Warn("[scan] 結果送信に失敗。リトライします",
							"url", reportURL, "attempt", attempt, "error", err)
						if attempt < 4 {
							time.Sleep(time.Duration(attempt*attempt) * time.Second) // 1s, 4s, 9s backoff
						}
					}
					if !reported {
						slog.Error("[scan] 結果の送信に最終的に失敗しました（結果は破棄されます）",
							"url", reportURL, "scanned", scanned, "matched", matched)
					}
				}(payload)
			}
		case transport.CmdReloadConfig:
			if err := cfgMgr.Load(); err != nil {
				slog.Error("設定の再読み込みに失敗しました", "error", err)
			}
		case transport.CmdLiveResponseStart:
			if payload, ok := cmd.Payload.(response.LiveResponseStartPayload); ok {
				// callback_url は server.url と同じ origin のときだけ受ける。
				// 違えば何も問い合わせずに捨てる（見直し A1。NATS に 1 通
				// 差し込めた者が、任意の HTTP サーバの返す文字列を実行させられた）。
				if _, err := startLiveResponse(ctx, cfg, payload); err != nil {
					slog.Error("ライブレスポンスの開始を拒否しました（callback_url がサーバと一致しません）",
						"session", payload.SessionID,
						"callback_url", payload.CallbackURL,
						"server_url", cfg.Server.URL,
						"error", err)
				}
			}
		case transport.CmdForensicsJob:
			if payload, ok := cmd.Payload.(transport.ForensicsJobPayload); ok {
				req := &forensics.JobRequest{
					JobID:     payload.JobID,
					Type:      payload.JobType,
					ProcessID: payload.ProcessID,
				}
				// 結果は CommandAck（command_id = job_id）で返す。ingestion が
				// forensics_jobs に書く。以前は api の /forensics/jobs/:id/result に
				// 認証なしで POST していて（利用者の JWT が要る口）、結果は一度も
				// 保存されていなかった。
				go func() {
					collector := forensics.New(cfg.Server.URL, cfg.Agent.ID, "")
					data, err := collector.Collect(ctx, req)
					if err != nil {
						slog.Error("[forensics] job failed",
							"job_id", req.JobID,
							"type", req.Type,
							"error", err,
						)
						_ = grpcClient.SendAck(ctx, req.JobID, false, err.Error(), nil)
						return
					}
					_ = grpcClient.SendAck(ctx, req.JobID, true, "", data)
					slog.Info("[forensics] job completed",
						"job_id", req.JobID,
						"type", req.Type,
						"bytes", len(data),
					)
				}()
			}
		case transport.CmdCertRenew:
			if payload, ok := cmd.Payload.(transport.CertRenewCmd); ok {
				go func(p transport.CertRenewCmd) {
					if err := grpcClient.RenewCertificate(ctx, p.RenewalToken); err != nil {
						slog.Error("[cert_renew] 証明書更新に失敗しました", "error", err)
						return
					}
					slog.Info("[cert_renew] 証明書を更新しました — 再接続します")
					// Close the current connection; RunWithReconnect will re-dial
					// with the new certificate that was written to disk.
					grpcClient.Reconnect()
				}(payload)
			}
		}
	})
	ackSender.set(grpcClient) // ここで実際の送信先が決まる

	// 受領待ちの journal（B13 (2)）。送ったがサーバの受領がまだの通を、agent が
	// 落ちても失わないように別の小さな退避にも書く。前の回の残りはここで退避へ
	// 移す（送り直しの印つき）。buffer/ の中に置かない —— 空になったときの
	// 作り直しが消す。開けなくても動く（落ちたときの保護が無くなるだけ）。
	inflightDir := filepath.Join(cfg.Quarantine.Dir, "buffer-inflight")
	if journal, err := transport.NewInflightJournal(inflightDir, bufKey); err != nil {
		slog.Warn("受領待ちの journal を開けません（agent が落ちたとき、受領待ちの通を失います）",
			"path", inflightDir, "error", err)
	} else if err := grpcClient.UseInflightJournal(journal); err != nil {
		slog.Warn("この回は受領待ちの journal を使いません（agent が落ちたとき、受領待ちの通を失います。残りは次に起きたときに移します）",
			"path", inflightDir, "error", err)
	}

	// 隔離ルールの継続監視。
	//
	// 隔離は一度掛けたら効き続けるものではない。iptables -F、ポリシーの再適用、
	// ファイアウォールサービスの再起動——ルールが消える経路はいくらでもある。
	// 適用直後の検証 (#733) はその後の消失を捕まえられないので、定期的に
	// 実態を読み返し、消えていれば同じ条件で貼り直す。
	// EDR_ISOLATION_DRIFT_INTERVAL で調整可（既定 2 分、0 で無効）。
	driftInterval := 2 * time.Minute
	if v := os.Getenv("EDR_ISOLATION_DRIFT_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			driftInterval = d
		} else {
			slog.Warn("EDR_ISOLATION_DRIFT_INTERVAL が不正です。既定(2m)を使います", "値", v)
		}
	}
	if driftInterval > 0 {
		go func() {
			ticker := time.NewTicker(driftInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					executor.CheckIsolationDrift(ctx)
				}
			}
		}()
		slog.Info("隔離ルールの継続監視を開始しました", "間隔", driftInterval)
	}

	// ─── Local ML anomaly detector ────────────────────────────
	mlDetector := scanner.NewLocalAnomalyDetector()

	// ─── Collectors ───────────────────────────────────────────
	processChan := make(chan collector.ProcessEvent, 1000)
	fileChan := make(chan collector.FileEvent, 1000)
	networkChan := make(chan collector.NetworkEvent, 1000)
	dnsChan := make(chan collector.DNSEvent, 500)
	registryChan := make(chan collector.RegistryEvent, 500)
	authChan := make(chan collector.AuthEvent, 500)
	imageLoadChan := make(chan collector.ImageLoadEvent, 1000)
	scriptChan := make(chan collector.ScriptContentEvent, 1000)

	processCollector, fileCollector, networkCollector, dnsCollector,
		registryCollector, authCollector := buildCollectors(cfg)
	imageLoadCollector := newPlatformImageLoadCollector()
	scriptCollector := newPlatformScriptCollector()

	// Memory monitor: forces a GC above the ceiling and logs it. Nothing stops
	// collecting — see the package doc for why throttling an ETW consumer loses
	// events instead of saving work.
	throttle.Start(ctx)

	// Periodic per-action file-event tallies. These answer a question the server
	// side cannot: whether the sensor ever PRODUCED a delete/rename, as opposed to
	// producing one that was lost downstream. Logged rather than served, because
	// the health server that would expose them is never started (nothing imports
	// internal/health).
	go collector.ReportFileEmitStats(ctx, 5*time.Minute)
	// ファイルの送信キュー飽和で落ちた数をハートビートの欠落にも載せる。
	// EmitFile は数えていたが端末のログにしか出ていなかった（2026-12-11）。
	telemetryloss.RegisterSource(telemetryloss.FileQueueFull, func() uint64 {
		var n uint64
		for _, st := range collector.FileEmitSnapshot() {
			n += st.Dropped
		}
		return n
	})

	// ★The agent's own cost, per interval. Until 2026-11-10 this was reported
	// nowhere: the only numbers anyone had came from measuring the process by
	// hand over SSM (31.8-33.0% of one core during a file burst on a 2 vCPU
	// endpoint — docs/results/live-20261008-windows-file-actor-shelf-overflow.md
	// section 24). You cannot set a quota you cannot observe, which is why this
	// comes before deciding whether to cap the agent at all (order 29, P5-38).
	go throttle.ReportSelfUsage(ctx, 5*time.Minute)

	// ─── Start services ───────────────────────────────────────
	var wg sync.WaitGroup

	// gRPC connection with auto-reconnect
	wg.Add(1)
	go func() {
		defer wg.Done()
		grpcClient.RunWithReconnect(ctx)
	}()

	// イベントが流れない静かな端末でも実行結果（ack）が返るように、溜まった
	// ack を定期的に送る。FlushAcks は以前から在ったが、どこからも呼ばれて
	// いなかった（フォレンジックの結果が届かないまま残る）。
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := grpcClient.FlushAcks(ctx); err != nil {
					slog.Debug("実行結果の定期送信に失敗しました（次回に積み直します）", "error", err)
				}
			}
		}
	}()

	// Detect kernel-protection capability (Ph1: detect + report, no enforcement).
	// On Linux this classifies eBPF LSM readiness (enforce/observe/poll); the
	// result is logged once and reported each heartbeat so fleet prevention
	// readiness is visible. See docs/design/Linux改ざん防止と実行前防御設計.md.
	protCaps := protection.Detect()
	slog.Info("保護能力を検出しました", "mode", string(protCaps.Mode), "detail", protCaps.String())

	// Heartbeat reporter — gRPC primary, HTTP fallback
	wg.Add(1)
	go func() {
		defer wg.Done()
		httpSender := heartbeat.NewHTTPSender(cfg.Server.URL, cfg.Agent.ID)
		sender := heartbeat.NewFallbackSender(grpcClient, httpSender)
		hbReporter := heartbeat.NewReporter(
			cfg.Agent.ID, version, osVersionString, cfg.Agent.Hostname,
			sender,
			30*time.Second,
			func() bool { return isolation.IsIsolated() },
			func() int { return buf.Len() },
			func() error { return isolation.Unisolate() },
		)
		// **隔離の巻き戻しは片側しかありませんでした。** 指示が届かない
		// まま DB だけが「隔離済み」になると、その端末は二度と隔離
		// されません。EDR サーバへの経路は残します —— 残さないと、次の
		// ハートビートも届かず、解除の指示も受け取れません。
		hbReporter.SetIsolateFunc(func(string) error {
			return isolation.Isolate(isolationServerHosts(cfg), nil)
		})
		hbReporter.SetProtectionMode(string(protCaps.Mode))
		hbReporter.SetTelemetryModeFunc(func() string { return string(telemetry.Aggregate()) })
		hbReporter.SetTelemetryDetailFunc(telemetry.String)
		hbReporter.SetUninstallGuardApplier(makeUninstallGuardApplier(*configPath))
		// 上限を超え続けていることをサーバへ（P5-45）。端末のログだけでは
		// 誰も読まないので、RHEL 機は 12 日間気づかれなかった。
		hbReporter.SetSelfMemoryFunc(func() *heartbeat.SelfMemory {
			return &heartbeat.SelfMemory{
				LimitMB:    throttle.MemLimitMB(),
				OverLimitS: throttle.OverLimitSeconds(),
				Sustained:  throttle.SustainedOverLimit(),
			}
		})
		// 検証を通って適用した版をサーバへ申告する（台帳 P4-21）。画面は
		// 公開中の版と端末ごとの適用版を並べ、届いていない端末を出す。
		hbReporter.SetRuleBundleVersionFunc(ruleBundle.CurrentVersion)
		hbReporter.Run(ctx)
	}()

	// Process monitoring
	if cfg.Collection.ProcessMonitoring && processCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := processCollector.Start(ctx, processChan); err != nil {
				slog.Error("プロセス監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Image-load (DLL) monitoring — Windows ETW. **Default ON**, opt-out via
	// EDR_AGENT_ETW_SENSORS=0 (force-on via EDR_AGENT_ETW=1); no-op collector on
	// other platforms or when opted out.
	// （`imageload_etw.go:57` が `etwSensorsEnabled()` で門を張る。2026-12-08 に
	// 「opt-in via EDR_AGENT_ETW」から直した —— remoteThread と同じ型の古さ。）
	if imageLoadCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := imageLoadCollector.Start(ctx, imageLoadChan); err != nil {
				slog.Error("イメージロード監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Script content (PowerShell ScriptBlock / AMSI) — Windows ETW. **Default ON**,
	// opt-out via EDR_AGENT_ETW_SENSORS=0.
	// （`script_etw.go:52` が `etwSensorsEnabled()` で門を張る。2026-12-08 に
	// 「opt-in」から直した。）
	if scriptCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := scriptCollector.Start(ctx, scriptChan); err != nil {
				slog.Error("スクリプト監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// CreateRemoteThread injection (T1055) — Windows ETW. **Default ON**, opt-out
	// via EDR_AGENT_ETW_SENSORS=0 (force-on via EDR_AGENT_ETW=1); no-op collector
	// on other platforms, when opted out, or if the ETW session cannot start.
	// Emits findings directly through the event sender.
	//
	// ★ここは「opt-in via EDR_AGENT_ETW」と書いていた（2026-11-16 に直した）。
	// 実装（`ETWRemoteThreadCollector.Start` → `etwSensorsEnabled`）は既定 ON で、
	// `platform_windows.go` 側のコメントだけが正しかった。**同じセンサーに
	// ついて 2 つのコメントが逆のことを言っていた。**
	if remoteThreadCollector := newPlatformRemoteThreadCollector(); remoteThreadCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := remoteThreadCollector.Start(ctx, cfg.Agent.ID, grpcClient); err != nil {
				slog.Error("リモートスレッド監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// TLS-handshake fingerprint (JA3/JA3S) — Linux eBPF kprobe capture of the
	// ClientHello/ServerHello; no-op sensor on other platforms or without the ebpf
	// tag. Emits tls_handshake findings directly through the event sender for the
	// server's C2-framework fingerprint blocklist.
	if tlsSensor := newPlatformTLSSensor(); tlsSensor != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tlsSensor.Start(ctx, cfg.Agent.ID, grpcClient); err != nil {
				slog.Debug("TLSフィンガープリント監視は無効です", "error", err)
			}
		}()
	}

	// PowerShell Module Logging (4103) — Windows ETW. **Default ON**, opt-out via
	// EDR_AGENT_ETW_SENSORS=0; no-op collector on other platforms or when opted
	// out. Emits ps_module findings (Payload / ContextInfo) directly through the
	// event sender for SigmaHQ ps_module category rules.
	// （`psmodule_etw.go:50` が `etwSensorsEnabled()` で門を張る。2026-12-08 に
	// 「opt-in via EDR_AGENT_ETW」から直した。）
	//
	// ★**このコレクタが動いていても、端末側の方針キーが無いと入力がほぼ無い。**
	// 4103 は `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging`
	// が無いと、自分でログを出すモジュールのときだけ散発的に流れる。33 本の
	// SigmaHQ ps_module ルール（sev 9 の 8d31a8ce を含む）がその空の入力に乗って
	// いた。**センサーの壊れではなく Windows 側の設定の穴**で、2026-11-30 に
	// 検証端末へ入れて初めて端から端まで発火した
	// （`docs/ATT&CK検知率測定計画.md` §3.1.2、
	// `deploy/scripts/enable-psmodule-logging.ps1`）。
	if psModuleCollector := newPlatformPSModuleCollector(); psModuleCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := psModuleCollector.Start(ctx, cfg.Agent.ID, grpcClient); err != nil {
				slog.Error("PowerShellモジュールログ監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// WMI activity (event-subscription persistence T1546.003 / remote WMI T1047) —
	// Windows ETW, opt-out via EDR_AGENT_ETW_SENSORS=0; no-op collector on other
	// platforms. Emits wmi_activity findings with SigmaHQ wmi_event field names.
	if wmiCollector := newPlatformWMIActivityCollector(); wmiCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := wmiCollector.Start(ctx, cfg.Agent.ID, grpcClient); err != nil {
				slog.Error("WMI監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Named-pipe creation (C2 named-pipe / Cobalt Strike) — Windows ETW.
	// **Default ON**, opt-out via EDR_AGENT_ETW_SENSORS=0; no-op collector on other
	// platforms or when opted out. Emits pipe_created findings (PipeName) directly
	// through the event sender for SigmaHQ pipe_created category rules.
	// （`pipe_etw.go:163` が `etwSensorsEnabled()` で門を張る。2026-12-08 に
	// 「opt-in via EDR_AGENT_ETW」から直した。）
	if namedPipeCollector := newPlatformNamedPipeCollector(); namedPipeCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := namedPipeCollector.Start(ctx, cfg.Agent.ID, grpcClient); err != nil {
				slog.Error("名前付きパイプ監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Audit-log-clear monitoring (Windows Security 1102 / System 104 → T1070.001).
	// Emits eventlog_cleared findings directly through the event sender.
	if eventLogClearCollector := newPlatformEventLogClearCollector(); eventLogClearCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := eventLogClearCollector.Start(ctx, cfg.Agent.ID, grpcClient); err != nil {
				slog.Error("イベントログ消去監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Service-installation monitoring (Windows System EID 7045 → T1543.003).
	// Emits service_installed findings directly through the event sender.
	if serviceInstallCollector := newPlatformServiceInstallCollector(); serviceInstallCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serviceInstallCollector.Start(ctx, cfg.Agent.ID, grpcClient); err != nil {
				slog.Error("サービスインストール監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// File monitoring
	if !cfg.Collection.FileMonitoring || fileCollector == nil {
		// **控えを引き当てる相手がいない。** 伝えないと、Windows では ETW が
		// ホスト上の全ファイル作成を誰も読まない棚に控え続ける
		// （platform/windows の fileActorDisabled を参照）。
		disablePlatformFileActor()
	}
	if cfg.Collection.FileMonitoring && fileCollector != nil {
		// The agent's own spool and log directories are always excluded, on top of
		// whatever the operator configured. Watching them is a feedback loop: the
		// spool write becomes a file event, which is queued into the spool, which
		// produces another write. See collector.SelfExclusions.
		excludedPaths := append(
			append([]string{}, cfg.Collection.ExcludedPaths...),
			collector.SelfExclusions(cfg.Quarantine.Dir, cfg.Logging.File)...,
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			fileCollector.SetPaths(cfg.Collection.MonitoredPaths, excludedPaths)
			if err := fileCollector.Start(ctx, fileChan); err != nil {
				slog.Error("ファイル監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Network monitoring
	if cfg.Collection.NetworkMonitoring && networkCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := networkCollector.Start(ctx, networkChan); err != nil {
				slog.Error("ネットワーク監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// DNS monitoring
	if cfg.Collection.DNSMonitoring && dnsCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := dnsCollector.Start(ctx, dnsChan); err != nil {
				slog.Warn("DNS監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Registry monitoring (Windows only)
	if cfg.Collection.RegistryMonitoring && registryCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := registryCollector.Start(ctx, registryChan); err != nil {
				slog.Warn("レジストリ監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Auth monitoring
	if cfg.Collection.AuthMonitoring && authCollector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := authCollector.Start(ctx, authChan); err != nil {
				slog.Warn("認証イベント監視の開始に失敗しました", "error", err)
			}
		}()
	}

	// Resource usage collector (CPU, memory, disk every 30s)
	wg.Add(1)
	go func() {
		defer wg.Done()
		resourceCollector := collector.NewResourceCollector(grpcClient, cfg.Agent.ID)
		resourceCollector.Run(ctx)
	}()

	// Per-process CPU and memory stats collector (every 30s)
	wg.Add(1)
	go func() {
		defer wg.Done()
		psCollector := collector.NewProcessStatsCollector(grpcClient, cfg.Agent.ID)
		slog.Info("[process_stats] プロセスリソースコレクターを起動しました")
		psCollector.Run(ctx)
	}()

	// File Integrity Monitoring (FIM) collector — SHA-256 polling, no cgo.
	// Enabled when cfg.FIM.Enabled == true OR FIM_ENABLED env var is "true".
	fimEnabled := cfg.FIM.Enabled || os.Getenv("FIM_ENABLED") == "true"
	if fimEnabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fimInterval := time.Duration(cfg.FIM.IntervalSec) * time.Second
			fimCollector := collector.NewFIMCollector(grpcClient, cfg.Agent.ID, fimInterval)
			slog.Info("[fim] FIMコレクターを起動しました", "interval", fimInterval)
			fimCollector.Run(ctx)
		}()
	}

	// Software inventory reporter — reads installed software and sends to server.
	// Reports on startup then every 6 hours.
	wg.Add(1)
	go func() {
		defer wg.Done()
		swReporter := software.NewReporter(cfg.Server.URL, cfg.Agent.ID, 6*time.Hour)
		slog.Info("[software] ソフトウェアインベントリレポーターを起動しました")
		swReporter.Run(ctx)
	}()

	// Disk-encryption reporter — probes LUKS/BitLocker/FileVault status and
	// sends it to the server. Reports on startup then every 12 hours.
	wg.Add(1)
	go func() {
		defer wg.Done()
		encReporter := encryption.NewReporter(cfg.Server.URL, cfg.Agent.ID, 12*time.Hour)
		slog.Info("[encryption] 暗号化ステータスレポーターを起動しました")
		encReporter.Run(ctx)
	}()

	// Hardening reporter — runs builtin CIS-style config checks and sends the
	// baseline to the server. Reports on startup then every 24 hours.
	wg.Add(1)
	go func() {
		defer wg.Done()
		hdReporter := hardening.NewReporter(cfg.Server.URL, cfg.Agent.ID, 24*time.Hour)
		slog.Info("[hardening] ハードニング評価レポーターを起動しました")
		hdReporter.Run(ctx)
	}()

	// Device collector — USB/external device connect/disconnect monitoring.
	// Always started; uses /sys/bus/usb/devices on Linux, drive-letter polling
	// on Windows.  Darwin returns zero events (no cgo/system_profiler).
	wg.Add(1)
	go func() {
		defer wg.Done()
		deviceCollector := collector.NewDeviceCollector(grpcClient, cfg.Agent.ID, 10*time.Second)
		slog.Info("[device] デバイスコレクターを起動しました")
		deviceCollector.Run(ctx)
	}()

	// Process execution block monitor — polls running processes every 5s and
	// checks against deny rules fetched from the server every 60s.
	wg.Add(1)
	go func() {
		defer wg.Done()
		pm := collector.NewProcessMonitor(
			grpcClient,
			cfg.Agent.ID,
			cfg.Server.URL,
			5*time.Second,
			60*time.Second,
		)
		slog.Info("[process_monitor] プロセス監視ブロッカーを起動しました")
		pm.Run(ctx)
	}()

	// eBPF LSM 実行前防御（Ph2 audit）— Linux + build tag "prevention" でのみ実体。
	// 既存の process_block deny ルール(絶対パス)を blocklist に投入し、exec を
	// カーネルで監視。auditモードのため拒否はせず process_block イベントで申告。
	// 非対応ホスト/タグ無しビルドでは no-op。
	wg.Add(1)
	go func() {
		defer wg.Done()
		runPreventionService(ctx, grpcClient, cfg.Agent.ID, cfg.Server.URL)
	}()

	// エージェント自己保護（Ph4 tamper）— Linux + build tag "prevention" でのみ実体。
	// eBPF LSM task_kill フックで agent への kill 試行を検知（audit、許可）。
	// 非対応ホスト/タグ無しビルドでは no-op。
	wg.Add(1)
	go func() {
		defer wg.Done()
		runTamperService(ctx, grpcClient, cfg.Agent.ID)
	}()

	// エージェント自己保護（ユーザーランド）— 全OS・全ビルドで実体がある唯一の経路。
	// カーネル層（上の runTamperService）は kill を拒否できるが prevention タグ配下で
	// 出荷ビルドに入らない。こちらは拒否はできないが、ウォッチドッグが記録した
	// エージェントの不審な停止・バイナリ/設定の改ざん・ウォッチドッグ自身の消滅を
	// 検知してサーバへ届ける。
	//
	// その前に、誰がプロセスを終了させたかの監査を立てる（Windows・opt-in）。
	// wdrevive がウォッチドッグの死に気づいたとき、殺した者を報告に載せる。
	startKillAudit(ctx)
	wg.Add(1)
	go func() {
		defer wg.Done()
		runTamperSelfProtect(ctx, grpcClient, cfg.Agent.ID, *configPath, startupIntegrityErr)
	}()

	// LSASS認証情報アクセス検知 M3（Windows + build tag "prevention" でのみ実体）。
	// ドライバの ObRegisterCallbacks で lsass への PROCESS_VM_READ（認証情報ダンプ）を
	// 検知し credential_access イベントで申告。非対応/タグ無しビルドでは no-op。
	wg.Add(1)
	go func() {
		defer wg.Done()
		runCredService(ctx, grpcClient, cfg.Agent.ID)
	}()

	// メモリ/インジェクション検知 M1（Linux + EDR_MEMORY_SCAN=1 でのみ実体）。
	// /proc/<pid>/maps の RWX/非バック実行領域をスキャンし memory イベントで申告。
	// 既定 off（負荷管理のため opt-in）。他プラットフォームでは no-op。
	wg.Add(1)
	go func() {
		defer wg.Done()
		runMemoryScanService(ctx, grpcClient, cfg.Agent.ID, memRules)
	}()

	// 署名済みルールバンドルの定期確認（台帳 P4-21、設計 3-3-1）。
	// 公開時の告知（rules_available）を取りこぼした端末・初めて入れた端末は、
	// これが無いと次の公開まで古い（または空の）ままになる。
	wg.Add(1)
	go func() {
		defer wg.Done()
		ruleBundle.RunPoll(ctx, rulebundle.DefaultPollInterval, memRules)
	}()

	// Fileless / in-memory execution detection (Linux eBPF, `-tags "ebpf prevention"`):
	// reports execveat(AT_EMPTY_PATH) — running code straight from a memfd/fd with no
	// file on disk (T1620/T1055). No-op on other builds/platforms.
	wg.Add(1)
	go func() {
		defer wg.Done()
		runFilelessService(ctx, grpcClient, cfg.Agent.ID)
	}()

	// ホスト整合性検知(Linux eBPF, `-tags "ebpf prevention"`): カーネルモジュール
	// ロード(init_module/finit_module, T1547.006)・namespace操作(unshare/setns,
	// T1611)・capability変更(capset, T1548.001)をsyscallレベルで検知。既存の
	// insmod/nsenter/chmod +s 等のCommandLineベースルールは、自作/リネームした
	// バイナリから直接syscallを呼ばれると回避されるため、その穴を塞ぐ。他プラット
	// フォームでは no-op。
	wg.Add(1)
	go func() {
		defer wg.Done()
		runHostIntegrityService(ctx, grpcClient, cfg.Agent.ID)
	}()

	// Event aggregator + sender
	wg.Add(1)
	go func() {
		defer wg.Done()
		// ★ 切り替えは **cfgMgr.Get** 越しに読む（スナップショットの cfg では
		// ない）。`apply_policy` が入れ替えた値をその場で見るため。
		runEventAggregator(ctx, cfg, newCollectionGate(cfgMgr.Get), grpcClient, mlDetector,
			processChan, fileChan, networkChan, dnsChan, registryChan, authChan, imageLoadChan, scriptChan)
	}()

	// Config file watcher
	go cfgMgr.WatchFile(60*time.Second, func() {
		slog.Info("設定ファイルが変更されました、再読み込みします")
	})

	slog.Info("EDR Agent が起動しました",
		"agent_id", cfg.Agent.ID,
		"hostname", cfg.Agent.Hostname,
		"server", cfg.Server.URL,
	)

	// ─── CPU プロファイル（依頼ファイルがあるときだけ） ──────────────
	// 稼働中の端末で CPU を食っている関数を測る手段が無かった
	// （2026-10-19、ENDPOINT-02 が 1 コアの 100%）。ネットワークには開かない。
	go cpuprofile.Watch(ctx, dataDir)

	// ─── Auto-update loop ─────────────────────────────────────
	upd := updater.New(cfg.Server.URL, cfg.Agent.ID, version, dataDir)
	updateAborts := newUpdateAbortState()

	// checkAndApplyUpdate performs one update check cycle.
	// 戻り値は「適用して停止に入ったか」。true のとき、この関数は既に cancel()
	// を呼んでいるので、呼び出し側は続きの処理をしない。
	//
	// **ウォッチドッグの監督下になければ適用しない**（agentupdate.go）。適用すると
	// 入れ替える者も起こし直す者もいないまま停止し、端末が黙る。
	checkAndApplyUpdate := func(label string) bool {
		if !applyAgentUpdate(ctx, upd, updateAborts, supervision.Detect, label) {
			return false
		}
		slog.Info("[updater] アップデートを適用しました。ウォッチドッグによる再起動を待機します")
		// The .update-pending marker file has already been written by Apply().

		// **os.Exit(0) では終わりません。**
		//
		// os.Exit は defer も後続の処理も飛ばします。この関数の下には
		//
		//	waitPlatformShutdown(10 * time.Second)
		//
		// があり、そこのコメントが理由を書いています ——「プロセスより長生き
		// した ETW セッションは OS に登録されたまま残り、**次の起動を静かに
		// 壊す**」。更新はその「次の起動」を数秒後に必ず行う経路なので、
		// **更新の終了だけが、いちばん悪い順序でセッションを残していました。**
		//
		// 検証端末で実測 (2026-09-01)。更新のたびに
		//
		//	スワップ完了 → 起動 0.6 秒後に 0xc0000005 → ロールバック
		//	→ 30 秒後にまた更新 → 起動直後に exit status 2 → ロールバック
		//	→ 3 回目でようやく成功
		//
		// を繰り返していました。終了コードが毎回違うのは、決定的なバグでは
		// なく残存セッションとの競合だからです。**その間サーバには新しい版と
		// して見えます** —— 落ちては巻き戻る端末が「更新済み」に見えました。
		//
		// 通常の停止経路を通し、セッションを畳んでから終わります。
		cancel()

		// 保険。停止が終わらないと更新が永久に適用されないので上限を切ります。
		// **ここで os.Exit するのは、セッションが残るより「更新が二度と入らない」
		// 方が重いからです。** 残った場合の症状（次の起動が失敗し、watchdog が
		// 巻き戻す）は回復しますが、更新が止まるのは回復しません。
		go func() {
			select {
			case <-time.After(updateShutdownGrace):
				slog.Warn("正常停止が終わりません。強制終了します（ETW セッションが残る可能性があります）",
					"grace", updateShutdownGrace.String())
				os.Exit(0)
			case <-time.After(24 * time.Hour):
			}
		}()
		return true
	}

	// ─── ウォッチドッグの更新 ─────────────────────────────────
	//
	// **エージェントは取ってくるだけで、据えない。** 据える対象はこのプロセスを
	// 起動している親であり、据えた結果を確かめられる者がここには残らない
	// （docs/design/ウォッチドッグ自動更新_誰が入れ替えるか.md §4）。
	//
	// 場所は**ウォッチドッグ自身が環境変数で教えてくる**。教えてこない場合は
	// 何もしない —— 据える実装を持たない古いウォッチドッグ、および自己更新を
	// 有効にしていない OS では、置いたバイナリを誰も据えず誰も消さないため。
	//
	// 置けたら停止する。据えられるのは「エージェントが走っていないループ先頭」
	// だけなので、こちらが終了しない限り永久に据わらない。
	checkAndStageWatchdogUpdate := func(label string) bool {
		watchdogPath := os.Getenv(wdupdate.PathEnv)
		if watchdogPath == "" {
			return false
		}
		// パッケージ管理下ではウォッチドッグも自分を入れ替えられない（同じ
		// /usr/local/bin に書けない）。パッケージ管理に任せる（agentupdate.go）。
		if pkg, _ := packageManaged(); pkg {
			return false
		}
		staged, err := upd.StageWatchdogUpdate(ctx, watchdogPath)
		if err != nil {
			slog.Warn("[updater] ウォッチドッグの更新を用意できませんでした",
				"label", label, "path", watchdogPath, "error", err)
			return false
		}
		if !staged {
			return false
		}
		slog.Info("[updater] 新しいウォッチドッグを用意しました。据え付けのため停止します",
			"label", label, "path", watchdogPath)
		cancel()
		go func() {
			select {
			case <-time.After(updateShutdownGrace):
				slog.Warn("正常停止が終わりません。強制終了します（ETW セッションが残る可能性があります）",
					"grace", updateShutdownGrace.String())
				os.Exit(0)
			case <-time.After(24 * time.Hour):
			}
		}()
		return true
	}

	// updateCycle は 1 回分の更新確認。**エージェントを先に見る。**
	// エージェント側が適用に入った場合は既に停止処理が始まっているので、
	// ウォッチドッグの用意はしない（次の起動で見る）。
	updateCycle := func(label string) {
		// **状態の報告を先に出す。** 更新の用意に失敗しても、据え付けに失敗した
		// 事実はサーバへ届く（ウォッチドッグは自分で送れない）。ここを後ろに
		// 置くと、更新経路が壊れている端末ほど何も報告しなくなる。
		reportWatchdogStatus(ctx, upd, dataDir)
		if checkAndApplyUpdate(label) {
			return
		}
		checkAndStageWatchdogUpdate(label)
	}

	go func() {
		// 起動直後チェック: 接続が安定するまで30秒待機してから実行。
		// 停止中にサーバー側でバージョンアップされていた場合に即対応する。
		select {
		case <-time.After(30 * time.Second):
			updateCycle("startup")
		case <-ctx.Done():
			return
		}

		// 以降は1時間ごとに定期チェック
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				updateCycle("periodic")
			case <-ctx.Done():
				return
			}
		}
	}()

	<-ctx.Done()
	slog.Info("シャットダウン中...")

	wg.Wait()

	// Collector Start() returns as soon as its supervisor goroutine is spawned, so
	// wg above says nothing about whether ETW sessions have been torn down. Wait for
	// them explicitly: a session that outlives the process stays registered with the
	// OS and can break the NEXT start, silently.
	waitPlatformShutdown(10 * time.Second)

	_ = grpcClient.Close()

	// **握っているものは最後に自分で離す。**
	//
	// プロセスが終われば OS も解放するが、そこに任せると解放の時刻が OS 任せに
	// なる。正常停止の直後はウォッチドッグが次のエージェントを起こす瞬間で、
	// 更新後の停止ならなおさら急いでいる。次の世代の起動を待たせないために、
	// 畳み終わったここで明示的に離す。
	if agentLock != nil {
		if err := agentLock.Release(); err != nil {
			slog.Warn("多重起動ロックの解放に失敗しました", "error", err)
		}
	}

	slog.Info("EDR Agent を停止しました")
}

// runEventAggregator batches events from all collectors and sends them.
func runEventAggregator(
	ctx context.Context,
	cfg *config.Config,
	gate *collectionGate,
	client *transport.GRPCClient,
	ml *scanner.LocalAnomalyDetector,
	processChan <-chan collector.ProcessEvent,
	fileChan <-chan collector.FileEvent,
	networkChan <-chan collector.NetworkEvent,
	dnsChan <-chan collector.DNSEvent,
	registryChan <-chan collector.RegistryEvent,
	authChan <-chan collector.AuthEvent,
	imageLoadChan <-chan collector.ImageLoadEvent,
	scriptChan <-chan collector.ScriptContentEvent,
) {
	const maxBatchEvents = 10_000

	batchInterval := time.Duration(cfg.Collection.EventBatchIntervalMS) * time.Millisecond
	ticker := time.NewTicker(batchInterval)
	defer ticker.Stop()

	type batchState struct {
		processes  []collector.ProcessEvent
		files      []collector.FileEvent
		networks   []collector.NetworkEvent
		dns        []collector.DNSEvent
		registries []collector.RegistryEvent
		auths      []collector.AuthEvent
		imageLoads []collector.ImageLoadEvent
		scripts    []collector.ScriptContentEvent
		seqID      uint64
	}

	batchLen := func(b *batchState) int {
		return len(b.processes) + len(b.files) + len(b.networks) +
			len(b.dns) + len(b.registries) + len(b.auths) + len(b.imageLoads) + len(b.scripts)
	}

	var current batchState
	var seqID uint64

	// ローカルアラート (異常スコアが閾値超え) は次の ticker を待たずに送る。
	alertGate := newLocalAlertGate(localAlertFlushGap)

	// 親プロセスの解決はエンドポイント側でしかできない。ppid は再利用される
	// 番号で、サーバ側でクエリを流す頃には親は終了している。エージェントは
	// 生成イベントを親が生きているうちに受け取る。
	parents := collector.NewParentResolver()

	// #nosec G115 -- PID は 32 bit に収まる（Windows の DWORD・Linux の pid_t）。
	ownDNS := newOwnServerDNS(cfg.Server.URL, uint32(os.Getpid()))
	// gRPC の送り先が別の名前（server.grpc_address）なら、その名前も自分の問い合わせ。
	ownDNS.addHost(transport.GRPCHost(cfg))
	ownDNSLogged := false

	flush := func() {
		if len(current.processes)+len(current.files)+len(current.networks)+len(current.dns)+
			len(current.registries)+len(current.auths)+len(current.imageLoads)+len(current.scripts) == 0 {
			return
		}
		seqID++

		var events []*v1.Event

		// ProcessEvents を変換
		//
		// スコアリングは受信時 (select の各 case) に済ませてある。flush の中で
		// 採点していた頃は、閾値を超えたことに気付くのがバッチ組み立て後 —
		// つまり「即時送信するかどうか」を決めるには手遅れだった。
		for _, p := range current.processes {
			evt := &v1.Event{
				Id:        p.ID,
				Timestamp: timestamppb.New(p.Timestamp),
				Type:      v1.EventType_EVENT_TYPE_PROCESS,
				Payload: &v1.Event_Process{
					Process: &v1.ProcessEvent{
						Pid:         p.PID,
						Ppid:        p.PPID,
						ProcessName: p.ProcessName,
						CommandLine: p.CommandLine,
						ImagePath:   p.ImagePath,
						Username:    p.Username,
						Action:      processAction(p.Action),
						EnvVars:     p.EnvVars,
						// PE VERSIONINFO (Windows renamed-binary / LOLBin Sigma rules).
						OriginalFileName: p.OriginalFileName,
						FileDescription:  p.FileDescription,
						ProductName:      p.ProductName,
						CompanyName:      p.CompanyName,
						// Token integrity level (Windows UAC-bypass / privesc rules).
						IntegrityLevel: p.IntegrityLevel,
						// Logon session ID (Windows elevated-shell / privesc rules).
						LogonId: p.LogonID,
						// Working directory (Windows; SigmaHQ CurrentDirectory, P4-38).
						CurrentDirectory: p.CurrentDirectory,
						// Parent, resolved on the endpoint (Sigma ParentImage).
						ParentName:  p.ParentName,
						ParentImage: p.ParentImage,
						// 祖先の系統。深さ 1 の親では区別できない誤検知
						// (SSM の IMDS アクセス等) を落とす材料。
						AncestorImages: p.AncestorImages,
						// 実行ファイルのハッシュ。
						//
						// **計算はしていましたが、載せていませんでした。**
						// エージェントは起動するプロセスごとに実行ファイルを
						// 最大 50 MB 読んで MD5・SHA1・SHA256 を計算し、
						// `evt.Hashes` に入れて、ここで捨てていました。
						// proto には `FileHashes hashes = 8` があります。
						//
						// サーバのハッシュ IOC 照合は、**照合するものを一度も
						// 受け取っていません。** 一致しなかったのではなく、
						// 材料が届いていませんでした。
						Hashes: protoHashes(p.Hashes),
						// Containment, from /proc (Linux).
						ContainerId:          p.Container.ID,
						ContainerPrivileged:  p.Container.Privileged,
						ContainerHostNetwork: p.Container.HostNetwork,
					},
				},
			}
			events = append(events, evt)
		}

		// FileEvents を変換
		for _, f := range current.files {
			evt := &v1.Event{
				Id:        f.ID,
				Timestamp: timestamppb.New(f.Timestamp),
				Type:      v1.EventType_EVENT_TYPE_FILE,
				Payload: &v1.Event_File{
					File: &v1.FileEvent{
						Path:        f.Path,
						OldPath:     f.OldPath,
						Action:      fileAction(f.Action),
						Pid:         f.PID,
						ProcessName: f.ProcessName,
						FileSize:    f.FileSize,
						// ファイルイベントのハッシュも同じく捨てられていました。
						Hashes: protoHashes(f.Hashes),
						// 利用者名。空のまま送るとサーバの UEBA が入口で捨てる。
						Username: f.Username,
					},
				},
			}
			events = append(events, evt)
		}

		// NetworkEvents を変換
		for _, n := range current.networks {
			evt := &v1.Event{
				Id:        n.ID,
				Timestamp: timestamppb.New(n.Timestamp),
				Type:      networkEventType(n),
				Payload: &v1.Event_Network{
					Network: &v1.NetworkEvent{
						SrcIp:       n.SrcIP,
						SrcPort:     uint32(n.SrcPort),
						DstIp:       n.DstIP,
						DstPort:     uint32(n.DstPort),
						Protocol:    n.Protocol,
						Direction:   networkDirection(n.Direction),
						BytesSent:   n.BytesSent,
						BytesRecv:   n.BytesRecv,
						Pid:         n.PID,
						ProcessName: n.ProcessName,
						Username:    n.Username,
						ImagePath:   n.ImagePath,
						DurationMs:  uint64(n.Duration.Milliseconds()),
					},
				},
			}
			events = append(events, evt)
		}

		// DNSEvents を変換
		for _, d := range current.dns {
			evt := &v1.Event{
				Id:        d.ID,
				Timestamp: timestamppb.New(d.Timestamp),
				Type:      v1.EventType_EVENT_TYPE_DNS,
				Payload: &v1.Event_Dns{
					Dns: &v1.DnsEvent{
						Query:       d.Query,
						QueryType:   d.QueryType,
						Answers:     d.Answers,
						Pid:         d.PID,
						ProcessName: d.ProcessName,
						// Linux では常に空。AF_PACKET はプロセスを観測できない。
						Username: d.Username,
					},
				},
			}
			events = append(events, evt)
		}

		// RegistryEvents を変換
		for _, r := range current.registries {
			evt := &v1.Event{
				Id:        r.ID,
				Timestamp: timestamppb.New(r.Timestamp),
				Type:      v1.EventType_EVENT_TYPE_REGISTRY,
				Payload: &v1.Event_Registry{
					Registry: &v1.RegistryEvent{
						KeyPath:     r.KeyPath,
						ValueName:   r.ValueName,
						ValueData:   r.ValueData,
						Action:      registryAction(r.Action),
						Pid:         r.PID,
						ProcessName: r.ProcessName,
						Username:    r.Username,
					},
				},
			}
			events = append(events, evt)
		}

		// AuthEvents を変換
		for _, a := range current.auths {
			evt := &v1.Event{
				Id:        a.ID,
				Timestamp: timestamppb.New(a.Timestamp),
				Type:      v1.EventType_EVENT_TYPE_AUTH,
				Payload: &v1.Event_Auth{
					Auth: &v1.AuthEvent{
						Username:      a.Username,
						Action:        authAction(a.Action),
						Success:       a.Success,
						SourceIp:      a.SourceIP,
						AuthMethod:    a.AuthMethod,
						FailureReason: a.FailReason,
						LogonType:     a.LogonType,
						EventId:       a.EventID,
						// Kerberos service ticket (4769) — the Kerberoasting input.
						TargetSpn:            a.TargetSPN,
						TicketEncryptionType: a.TicketEncryptionType,
					},
				},
			}
			events = append(events, evt)
		}

		// ImageLoadEvents を変換
		for _, il := range current.imageLoads {
			evt := &v1.Event{
				Id:        il.ID,
				Timestamp: timestamppb.New(il.Timestamp),
				Type:      v1.EventType_EVENT_TYPE_IMAGE_LOAD,
				Payload: &v1.Event_ImageLoad{
					ImageLoad: &v1.ImageLoadEvent{
						ImagePath:       il.ImagePath,
						Pid:             il.PID,
						ProcessName:     il.ProcessName,
						Signed:          il.Signed,
						SignatureStatus: il.SignatureStatus,
						Signer:          il.Signer,
						// 読み込んだ側の実体（Sigma の Image）。空なら送らない＝不明。
						ProcessImagePath: il.ProcessImagePath,
						// 読み込んだ側の利用者（P4-14）。空なら送らない＝不明。
						Username: il.Username,
					},
				},
			}
			events = append(events, evt)
		}

		// ScriptContentEvents を変換
		for _, s := range current.scripts {
			evt := &v1.Event{
				Id:        s.ID,
				Timestamp: timestamppb.New(s.Timestamp),
				Type:      v1.EventType_EVENT_TYPE_SCRIPT,
				Payload: &v1.Event_Script{
					Script: &v1.ScriptContentEvent{
						Engine:      s.Engine,
						Content:     s.Content,
						Pid:         s.PID,
						ProcessName: s.ProcessName,
						ContentHash: s.ContentHash,
						BlockNumber: s.BlockNumber,
						BlockTotal:  s.BlockTotal,
					},
				},
			}
			events = append(events, evt)
		}

		// Scrub invalid UTF-8 from all string fields before marshaling. Linux eBPF
		// argv and inotify filenames can carry arbitrary bytes; proto3 string fields
		// require valid UTF-8, so a single bad event makes the WHOLE batch fail to
		// marshal — silently dropping the clean events batched with it AND looping on
		// reconnect (observed: thousands of marshal failures poisoning telemetry).
		for _, e := range events {
			sanitizeEventStrings(e)
		}

		batch := &v1.EventBatch{
			AgentId:    cfg.Agent.ID,
			SequenceId: seqID,
			Platform:   currentPlatform(),
			Events:     events,
		}

		if err := client.SendEvents(ctx, batch); err != nil {
			slog.Warn("イベント送信に失敗しました", "error", err, "count", len(events))
		}

		current = batchState{seqID: seqID}
	}

	for {
		select {
		case <-ctx.Done():
			flush() // Final flush
			return

		case evt := <-processChan:
			// Name the parent and read the container context here, while the
			// process is still alive. Downstream nothing can: ppid is reused,
			// and /proc/<pid> is gone the moment the process exits. See
			// collector.ParentResolver and collector.ContainerContext.
			// ★**落とす前に Enrich を通す。** これが pid → 親・名前の対応表を
			// 埋めるので、飛ばすと他の種別の親が引けなくなる（collection_gate.go）。
			parents.EnrichProcess(&evt)
			if !gate.reports(kindProcess) {
				continue
			}
			current.processes = append(current.processes, evt)
			urgent := noteAnomaly(alertGate, time.Now(), "process", ml.ScoreProcess(evt),
				"process", evt.ProcessName, "pid", evt.PID, "cmdline", evt.CommandLine)
			if urgent || batchLen(&current) >= maxBatchEvents {
				flush()
			}

		case evt := <-fileChan:
			if !gate.reports(kindFile) {
				continue
			}
			current.files = append(current.files, evt)
			urgent := noteAnomaly(alertGate, time.Now(), "file", ml.ScoreFile(evt),
				"path", evt.Path, "action", evt.Action, "process", evt.ProcessName)
			if urgent || batchLen(&current) >= maxBatchEvents {
				flush()
			}

		case evt := <-networkChan:
			parents.EnrichNetwork(&evt)
			if !gate.reports(kindNetwork) {
				continue
			}
			current.networks = append(current.networks, evt)
			urgent := noteAnomaly(alertGate, time.Now(), "network", ml.ScoreNetwork(evt),
				"process", evt.ProcessName, "dst", evt.DstIP, "dst_port", evt.DstPort)
			if urgent || batchLen(&current) >= maxBatchEvents {
				flush()
			}

		case evt := <-dnsChan:
			// エージェント本体が自分の接続先を引いた問い合わせは送らない
			// （selfdns.go。PID と名前の完全一致の両方で絞る）。
			if ownDNS.drop(&evt) {
				if !ownDNSLogged {
					ownDNSLogged = true
					slog.Info("エージェント自身の接続先への DNS 問い合わせは送りません（自己ノイズ）",
						"query", evt.Query, "pid", evt.PID)
				}
				continue
			}
			if !gate.reports(kindDNS) {
				continue
			}
			current.dns = append(current.dns, evt)
			if batchLen(&current) >= maxBatchEvents {
				flush()
			}

		case evt := <-registryChan:
			if !gate.reports(kindRegistry) {
				continue
			}
			current.registries = append(current.registries, evt)
			if batchLen(&current) >= maxBatchEvents {
				flush()
			}

		case evt := <-authChan:
			if !gate.reports(kindAuth) {
				continue
			}
			current.auths = append(current.auths, evt)
			if batchLen(&current) >= maxBatchEvents {
				flush()
			}

		case evt := <-imageLoadChan:
			current.imageLoads = append(current.imageLoads, evt)
			if batchLen(&current) >= maxBatchEvents {
				flush()
			}

		case evt := <-scriptChan:
			current.scripts = append(current.scripts, evt)
			if batchLen(&current) >= maxBatchEvents {
				flush()
			}

		case <-ticker.C:
			flush()
		}
	}
}

// ─── Helper conversion functions ──────────────────────────────

// sanitizeEventStrings scrubs invalid UTF-8 from an event's string fields so the
// proto batch always marshals. Sources like Linux eBPF argv and inotify filenames
// can contain arbitrary bytes; an unsanitized field fails the whole-batch marshal
// (both wire send and disk-buffer), dropping clean events and triggering reconnect
// churn. Scrubbed at the send boundary so every source/type is covered. (Surfaced
// by deploy/robustness/run-robustness.sh — the half-open/burst test showed clean
// marker events vanishing because they were batched with invalid-UTF8 container argv.)
func sanitizeEventStrings(e *v1.Event) {
	clean := func(s string) string { return strings.ToValidUTF8(s, "") }
	switch p := e.Payload.(type) {
	case *v1.Event_Process:
		if p.Process != nil {
			p.Process.ProcessName = clean(p.Process.ProcessName)
			p.Process.CommandLine = clean(p.Process.CommandLine)
			p.Process.ImagePath = clean(p.Process.ImagePath)
			p.Process.Username = clean(p.Process.Username)
			p.Process.OriginalFileName = clean(p.Process.OriginalFileName)
			p.Process.FileDescription = clean(p.Process.FileDescription)
			p.Process.ProductName = clean(p.Process.ProductName)
			p.Process.CompanyName = clean(p.Process.CompanyName)
			for i, ev := range p.Process.EnvVars {
				p.Process.EnvVars[i] = clean(ev)
			}
		}
	case *v1.Event_File:
		if p.File != nil {
			p.File.Path = clean(p.File.Path)
			p.File.OldPath = clean(p.File.OldPath)
			p.File.ProcessName = clean(p.File.ProcessName)
		}
	case *v1.Event_Network:
		if p.Network != nil {
			p.Network.ProcessName = clean(p.Network.ProcessName)
			p.Network.ImagePath = clean(p.Network.ImagePath)
		}
	case *v1.Event_Dns:
		if p.Dns != nil {
			p.Dns.Query = clean(p.Dns.Query)
			p.Dns.ProcessName = clean(p.Dns.ProcessName)
		}
	}
}

func processAction(a string) v1.ProcessEvent_ProcessAction {
	switch a {
	case "create":
		return v1.ProcessEvent_PROCESS_ACTION_CREATE
	case "terminate":
		return v1.ProcessEvent_PROCESS_ACTION_TERMINATE
	case "inject":
		return v1.ProcessEvent_PROCESS_ACTION_INJECT
	case "hollow":
		return v1.ProcessEvent_PROCESS_ACTION_HOLLOW
	default:
		return v1.ProcessEvent_PROCESS_ACTION_UNSPECIFIED
	}
}

// applyServerPolicy applies an admin-console policy push.
//
// Only the toggles the server actually sends are touched. buildEnabledModules on
// the server emits at most {"network","dns"}; process, file, registry and auth
// monitoring are never named. Treating "absent" as "disable" would therefore turn
// OFF process and file collection the moment any policy is assigned — the whole
// sensor, silently, from a UI that never offered that choice. So the list is read
// as "these two, set to on/off" and everything else is preserved verbatim.
func applyServerPolicy(cfgMgr *config.Manager, throttle *resource.Throttle, dataDir string, p transport.ApplyPolicyCmd) {
	// ★The memory ceiling is applied before the early returns below. It does
	// not go through config.Manager, so a nil/empty config must not swallow it
	// — and it is the one limit on the policy screen the endpoint can honour.
	applyPolicyMemLimit(throttle, dataDir, p.MemLimitMB)
	if cfgMgr == nil {
		return
	}
	if cfgMgr.Get() == nil {
		return
	}
	// ★**面倒を見ると言われた切り替えだけを書き換える。**
	//
	// `EnabledModules` は「入っているもの」しか運べないので、欠けている名前を
	// 「切れ」と読むと、**サーバが知らない切り替えまで切ってしまう**。
	// `ManagedModules` が「このサーバが決める名前」で、無いとき（古いサーバ）は
	// 従来どおり network/dns だけを決める集合として扱う —— つまり**更新した
	// 瞬間に挙動が変わらない**（台帳 P5-43）。
	known := map[string]bool{"network": true, "dns": true, "process": true, "file": true, "registry": true}
	managed := p.ManagedModules
	if len(managed) == 0 {
		managed = []string{"network", "dns"}
	}
	enabled := map[string]bool{}
	var unknown []string
	for _, m := range p.EnabledModules {
		name := strings.ToLower(strings.TrimSpace(m))
		if !known[name] {
			unknown = append(unknown, m)
			continue
		}
		enabled[name] = true
	}
	var mlist, elist []string
	for _, m := range managed {
		name := strings.ToLower(strings.TrimSpace(m))
		if !known[name] {
			unknown = append(unknown, m)
			continue
		}
		mlist = append(mlist, name)
		if enabled[name] {
			elist = append(elist, name)
		}
	}
	network, dns := enabled["network"], enabled["dns"]
	// ★Only the two toggles are written, and the Manager remembers them so the
	// next Load() does not revert to the file. Nothing else in the config is
	// touched — the older shape passed every collection field through from the
	// config it had just read, which was safe exactly once and could not be
	// remembered (config.PolicyModules says why).
	// ★The ceiling saved is the one NOW IN FORCE, not the one requested.
	//
	// SetMemLimitMB refuses a value below MinMemoryLimitMB or at/below the
	// resident size and keeps the previous ceiling. Saving the request instead
	// would store a value the throttle rejected, and the next restart would
	// restore it — the server allows 64MB, so a refused 64MB would become
	// active on reboot and force a GC every 10 seconds, which is the pathology
	// the floor exists to prevent. 0 when no throttle (tests).
	accepted := 0
	if throttle != nil {
		accepted = int(throttle.MemLimitMB())
	}
	pm := config.PolicyModules{
		PolicyID: p.PolicyID,
		// ★ Network / DNS も書く。**端末を古い版へ戻したときに読めるように**
		// （あちらは Managed / Enabled を知らない）。
		Network:    network,
		DNS:        dns,
		Managed:    mlist,
		Enabled:    elist,
		MemLimitMB: accepted,
	}
	cfgMgr.ApplyPolicyModules(pm)
	// ★Saved so a restart does not undo it. A failed save is logged, not
	// fatal: the policy is in force now, and the next restart would go back to
	// the file's values — so the line has to say that rather than leave the
	// operator believing the screen and the endpoint agree.
	if err := config.SavePolicyModules(dataDir, pm); err != nil {
		slog.Warn("[apply_policy] ポリシーを控えられませんでした（再起動で設定ファイルの値に戻ります）",
			"policy", p.PolicyID, "error", err)
	}
	slog.Info("[apply_policy] ポリシーを適用しました",
		"policy", p.PolicyID, "面倒を見る", mlist, "入っているもの", elist)
	if len(unknown) > 0 {
		slog.Warn("[apply_policy] 未対応のモジュール名を無視しました", "modules", unknown)
	}
	// Reported, not applied: the agent has no scan scheduler. Logging the gap
	// beats pretending the knob took effect.
	//
	// ★cpu_limit_pct used to be reported here too. It is gone from both ends in
	// order 31 (2026-11-18): the server no longer sends it and ApplyPolicyCmd no
	// longer carries it, because nothing on the endpoint can honour a CPU
	// ceiling — order 28 removed the declared 5% (the agent uses 5.5-5.6% of one
	// core while idle), and order 29 measured that making an ETW consumer yield
	// loses events instead of saving work. See internal/resource's package doc.
	if p.ScanIntervalMin > 0 {
		slog.Warn("[apply_policy] 未対応の項目があります(受信のみ)",
			"scan_interval_min", p.ScanIntervalMin)
	}
}

// applyPolicyMemLimit puts the policy's memory ceiling into force, or says why
// it did not.
//
// ★Both outcomes are logged with the number that decided them. The ceiling
// logs only on a transition, so without this line an operator who set a value
// the endpoint refused would see nothing at all — and the refusal matters: a
// ceiling at or below the agent's resident size forces a stop-the-world GC
// every 10 seconds for as long as the policy stands (order 33; 87 hours of it
// on ENDPOINT-01 before #1994).
func applyPolicyMemLimit(throttle *resource.Throttle, dataDir string, limitMB int) {
	if throttle == nil || limitMB <= 0 {
		return
	}
	before := throttle.MemLimitMB()
	if err := throttle.SetMemLimitMB(uint64(limitMB)); err != nil {
		slog.Warn("[apply_policy] メモリ上限を入れませんでした（前の値のままです）",
			"要求", limitMB, "いまの上限_mb", before, "理由", err)
		return
	}
	// ★Written to disk because nothing replays apply_policy and the updater
	// restarts the agent on every version. A failed write is logged, not
	// fatal: the ceiling is in force now, and the next restart would fall back
	// to the built-in default — so the line has to say so rather than leave
	// the operator believing the value is durable.
	if err := resource.SaveMemLimitMB(dataDir, uint64(limitMB)); err != nil {
		slog.Warn("[apply_policy] メモリ上限を控えられませんでした（再起動で既定に戻ります）",
			"limit_mb", limitMB, "default_mb", uint64(resource.DefaultMaxMemoryMB), "error", err)
	}
	slog.Info("[apply_policy] メモリ上限を変えました",
		"前_mb", before, "後_mb", throttle.MemLimitMB())
}

func fileAction(a string) v1.FileEvent_FileAction {
	switch a {
	case "create":
		return v1.FileEvent_FILE_ACTION_CREATE
	case "modify":
		return v1.FileEvent_FILE_ACTION_MODIFY
	case "delete":
		return v1.FileEvent_FILE_ACTION_DELETE
	case "rename":
		return v1.FileEvent_FILE_ACTION_RENAME
	case "execute":
		return v1.FileEvent_FILE_ACTION_EXECUTE
	case "access":
		// **読み取りはここに無く、既定の UNSPECIFIED に落ちていました。**
		// `file_collector_linux.go` は /etc/shadow などに IN_ACCESS 監視を張り、
		// `inotifyMaskToAction` が "access" を返します。その値をここが捨てて
		// いたので、機微ファイルの読み取り監査 (T1003.008 / T1087.001 /
		// T1552.004) の信号は、対応表に無いだけの操作と区別が付かない形で
		// サーバに届いていました。
		return v1.FileEvent_FILE_ACTION_ACCESS
	default:
		return v1.FileEvent_FILE_ACTION_UNSPECIFIED
	}
}

func registryAction(a string) v1.RegistryEvent_RegistryAction {
	switch a {
	case "create":
		return v1.RegistryEvent_REGISTRY_ACTION_CREATE
	case "modify":
		return v1.RegistryEvent_REGISTRY_ACTION_MODIFY
	case "delete":
		return v1.RegistryEvent_REGISTRY_ACTION_DELETE
	case "query":
		return v1.RegistryEvent_REGISTRY_ACTION_QUERY
	default:
		return v1.RegistryEvent_REGISTRY_ACTION_UNSPECIFIED
	}
}

func authAction(a string) v1.AuthEvent_AuthAction {
	switch a {
	case "login":
		return v1.AuthEvent_AUTH_ACTION_LOGIN
	case "logout":
		return v1.AuthEvent_AUTH_ACTION_LOGOUT
	case "privilege":
		return v1.AuthEvent_AUTH_ACTION_PRIVILEGE
	case "failed":
		return v1.AuthEvent_AUTH_ACTION_FAILED
	case "kerberos_service_ticket":
		return v1.AuthEvent_AUTH_ACTION_SERVICE_TICKET
	default:
		return v1.AuthEvent_AUTH_ACTION_UNSPECIFIED
	}
}

// networkEventType は接続の始まりを EVENT_TYPE_NETWORK、終わり（通信量が載る）を
// EVENT_TYPE_NETWORK_CLOSE で送る。同じ種別で終わりも送ると、サーバで network を
// 1 接続 1 件として数える検知（RDP ブルートフォースの件数ルール・ビーコン）が
// 二重に数える。NETWORK_CLOSE を知らない古いサーバはこの種別を捨てる。
func networkEventType(n collector.NetworkEvent) v1.EventType {
	if n.Closed {
		return v1.EventType_EVENT_TYPE_NETWORK_CLOSE
	}
	return v1.EventType_EVENT_TYPE_NETWORK
}

func networkDirection(d string) v1.NetworkEvent_NetworkDirection {
	switch d {
	case "inbound":
		return v1.NetworkEvent_NETWORK_DIRECTION_INBOUND
	case "outbound":
		return v1.NetworkEvent_NETWORK_DIRECTION_OUTBOUND
	default:
		return v1.NetworkEvent_NETWORK_DIRECTION_UNSPECIFIED
	}
}

func currentPlatform() v1.Platform {
	switch runtime.GOOS {
	case "linux":
		return v1.Platform_PLATFORM_LINUX
	case "windows":
		return v1.Platform_PLATFORM_WINDOWS
	case "darwin":
		return v1.Platform_PLATFORM_DARWIN
	default:
		return v1.Platform_PLATFORM_UNSPECIFIED
	}
}

// ─── Platform-specific component factories ────────────────────

// buildPlatformComponents creates platform-specific implementations.
// The actual implementations are in platform/windows, platform/linux, platform/darwin
// and are selected at compile time via build tags.
func buildPlatformComponents(cfg *config.Config) (
	collector.IsolationManager,
	collector.ProcessManager,
	collector.FileQuarantine,
) {
	return newPlatformIsolation(cfg), newPlatformProcessMgr(), newPlatformQuarantine(cfg)
}

func buildCollectors(cfg *config.Config) (
	collector.ProcessCollector,
	collector.FileCollector,
	collector.NetworkCollector,
	collector.DNSCollector,
	collector.RegistryCollector,
	collector.AuthCollector,
) {
	return newPlatformProcessCollector(), newPlatformFileCollector(),
		newPlatformNetworkCollector(), newPlatformDNSCollector(),
		newPlatformRegistryCollector(), newPlatformAuthCollector()
}

// ─── Enrollment ───────────────────────────────────────────────

// runEnrollment lives in enrollcmd.go.

// getLocalIPs returns all non-loopback IPv4 addresses, plus public IP if available.
func getLocalIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.To4() != nil {
				ips = append(ips, ip.String())
			}
		}
	}

	// クラウド環境ではNICにパブリックIPが見えないため、メタデータサービスから取得する
	if pub := fetchPublicIPFromMetadata(); pub != "" {
		for _, existing := range ips {
			if existing == pub {
				return ips
			}
		}
		ips = append(ips, pub)
	}
	return ips
}

// fetchPublicIPFromMetadata はEC2/Azure/GCPのメタデータサービスからパブリックIPを取得する。
func fetchPublicIPFromMetadata() string {
	client := &http.Client{Timeout: time.Second}

	// AWS EC2 IMDSv2
	tokenReq, err := http.NewRequest(http.MethodPut, "http://169.254.169.254/latest/api/token", nil)
	if err == nil {
		tokenReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "21600")
		tokenResp, err := client.Do(tokenReq)
		if err == nil && tokenResp.StatusCode == http.StatusOK {
			defer tokenResp.Body.Close()
			tokenBytes, err := io.ReadAll(tokenResp.Body)
			if err == nil {
				token := strings.TrimSpace(string(tokenBytes))
				ipReq, err := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest/meta-data/public-ipv4", nil)
				if err == nil {
					ipReq.Header.Set("X-aws-ec2-metadata-token", token)
					ipResp, err := client.Do(ipReq)
					if err == nil && ipResp.StatusCode == http.StatusOK {
						defer ipResp.Body.Close()
						ipBytes, err := io.ReadAll(ipResp.Body)
						if err == nil {
							if ip := strings.TrimSpace(string(ipBytes)); ip != "" {
								return ip
							}
						}
					}
				}
			}
		}
	}

	// AWS EC2 IMDSv1 フォールバック
	resp, err := client.Get("http://169.254.169.254/latest/meta-data/public-ipv4")
	if err == nil && resp.StatusCode == http.StatusOK {
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err == nil {
			if ip := strings.TrimSpace(string(b)); ip != "" {
				return ip
			}
		}
	}

	return ""
}

// ─── Defaults ─────────────────────────────────────────────────

func defaultConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\ProgramData\EDRAgent\config\config.toml`
	case "darwin":
		return "/etc/edr-agent/config.toml"
	default:
		return "/etc/edr-agent/config.toml"
	}
}

// deriveBufferKey derives a 32-byte AES-256 key from the agent ID using SHA-256.
// The key is deterministic per-agent and never transmitted.
func deriveBufferKey(agentID string) []byte {
	// Import crypto/sha256 at the top of the file.
	// We embed a fixed domain separator to prevent key reuse.
	const domain = "edr-agent-buffer-key-v1:"
	h := sha256.New()
	h.Write([]byte(domain + agentID))
	return h.Sum(nil) // 32 bytes
}

// hashFileSHA256 returns the hex-encoded SHA-256 of a file. Returns an empty
// string on error so the caller can include a best-effort hash in the scan
// report without aborting the whole result on a single unreadable file.
// The scanner has already validated that the file exists and is <64MB at
// the call site, so this only needs to handle transient I/O errors.
func hashFileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// protoHashes converts the agent's hashes for the wire, or nil when there are
// none.
//
// **空のハッシュを送らないのは意図です。** 3つとも空の FileHashes を
// 載せると、サーバからは「ハッシュを取ったが空だった」に見えます。
// 取れなかったものは、欄ごと出しません —— 未測定を測定値にしない、
// という同じ規則です。
func protoHashes(h collector.FileHashes) *v1.FileHashes {
	if h.MD5 == "" && h.SHA1 == "" && h.SHA256 == "" {
		return nil
	}
	return &v1.FileHashes{Md5: h.MD5, Sha1: h.SHA1, Sha256: h.SHA256}
}

// deferredAckSender は response.Executor と GRPCClient の相互依存を解く。
//
// Executor はコマンド実行結果を送るために AckSender を必要とし、GRPCClient は
// 受け取ったコマンドを実行するために Executor を必要とする。生成順をどちらに
// しても片方が先に要る。薄い転送を挟み、grpcClient が出来た時点で差し込む。
//
// これが無かったために NewExecutor へ nil が渡され（"ack sender set below" と
// あるが、その "below" は存在しなかった）、エージェントはコマンドの実行結果を
// 一度も返していなかった。AckSender の実装型が agent 内に 1 つも無い状態だった。
type deferredAckSender struct {
	mu     sync.Mutex
	target response.AckSender
}

func (d *deferredAckSender) set(target response.AckSender) {
	d.mu.Lock()
	d.target = target
	d.mu.Unlock()
}

func (d *deferredAckSender) SendAck(ctx context.Context, commandID string, success bool, errMsg string, result []byte) error {
	d.mu.Lock()
	t := d.target
	d.mu.Unlock()
	if t == nil {
		// 起動直後にコマンドが来た場合。送れないことを黙らせない。
		slog.Warn("ACK の送信先が未設定です", "command_id", commandID)
		return nil
	}
	return t.SendAck(ctx, commandID, success, errMsg, result)
}
