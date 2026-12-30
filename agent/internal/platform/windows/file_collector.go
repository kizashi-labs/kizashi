//go:build windows

package windows

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"sync/atomic"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/google/uuid"
	"golang.org/x/sys/windows"
)

// ReadDirectoryChangesW flags
const (
	fileNotifyChangeFileName   = 0x00000001
	fileNotifyChangeDirName    = 0x00000002
	fileNotifyChangeAttributes = 0x00000004
	fileNotifyChangeSize       = 0x00000008
	fileNotifyChangeLastWrite  = 0x00000010
	fileNotifyChangeSecurity   = 0x00000100

	fileActionAdded          = 0x00000001
	fileActionRemoved        = 0x00000002
	fileActionModified       = 0x00000003
	fileActionRenamedOldName = 0x00000004
	fileActionRenamedNewName = 0x00000005
)

// fileNotifyInformation mirrors the Win32 FILE_NOTIFY_INFORMATION structure.
type fileNotifyInformation struct {
	NextEntryOffset uint32
	Action          uint32
	FileNameLength  uint32
	FileName        [1]uint16
}

// WindowsFileCollector implements collector.FileCollector using ReadDirectoryChangesW.
type WindowsFileCollector struct {
	monitored []string
	filter    *collector.PathFilter

	// 実行主体を引けなかった create を、控えが届くまで待たせる待ち行列。
	// Start で作る（それ以前の watchDirectory はありえない）。
	deferrer *fileActorDeferrer

	// **handles は複数のゴルーチンが同時に触ります。**
	//
	// Start は監視パスの数だけ watchDirectory を起動し、その全部が同じ
	// スライスに append していました。**排他なしの並行 append はスライス
	// ヘッダ（ポインタ・長さ・容量）を破り、任意のアドレスへ書き込みます。**
	// 症状はアクセス違反 (0xc0000005) で、落ちる場所は append そのものとは
	// 限りません。Stop も同じスライスを読み書きします。
	//
	// 検証端末で実測 (2026-09-01): エージェントは起動のたびに 2〜3 回
	// 0xc0000005 で落ちてから安定していました。スタックの先頭は
	// 「created by WindowsFileCollector.Start in goroutine 35」です。
	//
	// 集合にしたのは、**閉じる責任を 1 回に決める**ためです（下の releaseHandle）。
	//
	// 値は、その watchDirectory が抜けたときに閉じる done です（Stop が待つ）。
	mu      sync.Mutex
	handles map[windows.Handle]chan struct{}

	// Stop が呼ばれたか。立ったあとは新しい監視を始めない（addHandle が断る）。
	// 立てるのは mu を持っているときだけ。読むのは監視ループから排他なしで。
	stopping atomic.Bool

	dropped atomic.Uint64 // events lost to a saturated send queue
}

// addHandle registers a watch handle so Stop can unblock it, and returns the
// channel the watcher must close (via releaseHandle) when it exits.
//
// **Stop の後は登録を断ります**（ok = false）。断られた監視は自分でハンドルを
// 閉じて抜けること。登録してしまうと、Stop が見終わった後に始まった監視を
// 誰も止めません。
func (c *WindowsFileCollector) addHandle(h windows.Handle) (done chan struct{}, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopping.Load() {
		return nil, false
	}
	if c.handles == nil {
		c.handles = make(map[windows.Handle]chan struct{})
	}
	done = make(chan struct{})
	c.handles[h] = done
	return done, true
}

// releaseHandle closes h and tells Stop that its watcher has exited.
//
// **閉じるのは監視している本人だけです。** 以前は Stop も閉じていました。
// 二重クローズ（閉じ済みの値は OS に再利用されるので、二度目は無関係な誰かの
// ハンドルを閉じる）を避けるための所有の記録がここにありましたが、Stop が
// 閉じなくなったので、所有者は常に 1 人です。
//
// Stop が閉じなくなった理由は Stop のコメントを参照（同期ハンドルで待っている
// あいだの CloseHandle は戻らない）。この関数が呼ばれるのは
// ReadDirectoryChangesW から戻った後なので、待っている I/O はありません。
func (c *WindowsFileCollector) releaseHandle(h windows.Handle) {
	c.mu.Lock()
	done, ours := c.handles[h]
	delete(c.handles, h)
	c.mu.Unlock()
	_ = windows.CloseHandle(h)
	if ours {
		close(done)
	}
}

// NewWindowsFileCollector creates a new Windows file change collector.
func NewWindowsFileCollector() *WindowsFileCollector {
	return &WindowsFileCollector{}
}

// SetPaths configures monitored and excluded paths. Excluded paths are enforced in
// watchDirectory before an event is hashed or emitted.
func (c *WindowsFileCollector) SetPaths(monitored, excluded []string) {
	c.monitored = monitored
	c.filter = collector.NewPathFilter(excluded)
}

// Start begins watching filesystem changes using ReadDirectoryChangesW.
func (c *WindowsFileCollector) Start(ctx context.Context, out chan<- collector.FileEvent) error {
	paths := c.monitored
	if len(paths) == 0 {
		// Default high-value paths to watch on Windows
		systemRoot := os.Getenv("SystemRoot")
		if systemRoot == "" {
			systemRoot = `C:\Windows`
		}
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		paths = []string{
			systemRoot + `\System32`,
			systemRoot + `\SysWOW64`,
			programData,
			`C:\Users`,
			`C:\Temp`,
		}
	}

	// ETW 側が控える対象を、いま決まった監視ルートに合わせる。
	// **ここを呼ばないと、ホスト上の全ファイル作成が棚に流れ込む**
	// （file_actor.go の setFileActorRoots を参照）。
	setFileActorRoots(paths)
	startFileActorStatsReporter(ctx)

	// 外れた create を待ってから送るワーカー（file_actor_deferred.go）。
	c.deferrer = newFileActorDeferrer()
	go c.deferrer.run(ctx, func(e collector.FileEvent) {
		collector.EmitFile(ctx, out, e, &c.dropped)
	})

	for _, path := range paths {
		path := path // capture for goroutine
		go c.watchDirectory(ctx, path, out)
	}

	return nil
}

func (c *WindowsFileCollector) watchDirectory(ctx context.Context, dirPath string, out chan<- collector.FileEvent) {
	pathPtr, err := windows.UTF16PtrFromString(dirPath)
	if err != nil {
		slog.Error("ファイル監視を開始できません（パスを変換できない）。このルートは監視されません",
			"path", dirPath, "error", err)
		return
	}

	handle, err := windows.CreateFile(
		pathPtr,
		windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		// **FILE_FLAG_OVERLAPPED を外します。**
		//
		// 以前はここで OVERLAPPED を指定しながら、下の ReadDirectoryChanges には
		// lpOverlapped に nil を渡していました。**その組み合わせの動作は未定義です。**
		// 非同期ハンドルに対する呼び出しは即座に戻り、カーネルはその後で buf へ
		// 書き込みます —— こちらは戻ってきた buf をすぐ読み、次の周回で同じ buf を
		// 渡し直します。**カーネルの書き込みと Go 側の読み書きが重なります。**
		// bytesReturned も、その時点では意味を持ちません。
		//
		// 同期ハンドルにすれば ReadDirectoryChangesW は変更が来るまで待ち、
		// bytesReturned は実際に書かれた量になります。停止は Stop が
		// CancelIoEx で待ちを取り消すことで解けます（呼び出しは
		// ERROR_OPERATION_ABORTED で戻り、下の分岐で return）。**閉じて解く
		// のではありません** —— Stop のコメントを参照。
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		slog.Error("ファイル監視を開始できません（ディレクトリを開けない）。このルートは監視されません",
			"path", dirPath, "error", err)
		return
	}

	if _, ok := c.addHandle(handle); !ok {
		// Start の直後に Stop された。監視を始める前なので、閉じて抜けるだけ。
		_ = windows.CloseHandle(handle)
		return
	}
	defer c.releaseHandle(handle)

	buf := newNotifyBuffer()
	const watchFlags = fileNotifyChangeFileName | fileNotifyChangeDirName |
		fileNotifyChangeAttributes | fileNotifyChangeSize | fileNotifyChangeLastWrite

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		// Stop の取り消しは、待っている呼び出しにしか効かない。イベントを
		// 処理している最中（ハッシュ計算など）に取り消されたなら、ここで気づく。
		// **ここと呼び出しのあいだに Stop が来る隙は残る**ので、Stop は
		// この監視が抜けるまで取り消しを繰り返す。
		if c.stopping.Load() {
			return
		}

		var bytesReturned uint32
		err := windows.ReadDirectoryChanges(
			handle,
			&buf[0],
			uint32(len(buf)),
			true, // watch subtree
			watchFlags,
			&bytesReturned,
			nil,
			0,
		)
		if err != nil {
			// 停止時は Stop が待ちを取り消すので、ここに来るのが正常。
			//
			// ★★**それ以外で抜けるときは必ず書く。** 以前はここも黙って
			// return していた。1.4.20 では全ルートの監視が初回の呼び出しで
			// ERROR_NOACCESS を返して終わっていたのに（newNotifyBuffer 参照）、
			// エージェントは動き続け、プロセスや ETW のイベントは届き続けたので、
			// **ファイルイベントだけが 1 件も来ない**状態が外から見えなかった。
			if ctx.Err() == nil && !c.stopping.Load() {
				slog.Error("ファイル監視が止まりました。このルートのファイルイベントは届きません",
					"path", dirPath, "error", err)
			}
			return
		}

		if bytesReturned == 0 {
			continue
		}

		offset := uint32(0)
		for offset < bytesReturned {
			info := (*fileNotifyInformation)(unsafe.Pointer(&buf[offset]))

			// Decode UTF-16 filename
			nameLen := info.FileNameLength / 2
			nameSlice := (*[32767]uint16)(unsafe.Pointer(&info.FileName[0]))[:nameLen:nameLen]
			name := syscall.UTF16ToString(nameSlice)
			fullPath := filepath.Join(dirPath, name)

			// Enforce excluded_paths BEFORE hashing. The agent's own spool lives
			// under C:\ProgramData\EDRAgent\quarantine\buffer, which is inside the
			// default C:\ProgramData watch root (subtree=true) — hashing those
			// writes and emitting them re-enters the spool and amplifies without
			// bound. See collector.SelfExclusions.
			if !c.filter.Excluded(fullPath) {
				action := winActionToString(info.Action)
				evt := collector.FileEvent{
					ID:        uuid.New().String(),
					Timestamp: time.Now(),
					Path:      fullPath,
					Action:    action,
				}

				if action == "create" || action == "modify" {
					evt.Hashes = windowsHashFile(fullPath)
					if fi, err := os.Stat(fullPath); err == nil {
						evt.FileSize = fi.Size()
					}
				}

				// 誰が作ったか。`ReadDirectoryChangesW` は報告しないので、ETW の
				// Kernel-File 側が控えた PID から引き当てる（file_actor.go）。
				//
				// **操作ごとに別の控えから引く。** 作成は作成の控え（file_actor.go）、
				// 削除・名前変更はその操作の控え（file_actor_ops.go）。作成の控えを
				// 後続の操作に貼り付けると**作成者を実行者として報告する**ことに
				// なる。触った人が同じとは限らない。
				//
				// ★★**modify（書き込み）には付けない。意図した空欄である**
				// （2026-09-29 に利用者が決定。不具合として直さないこと）。
				// ETW の Write（イベント 16）は**パスを運ばず**、FileObject /
				// FileKey で先行する Create と結び付けるしかない。検証端末での実測:
				//
				//	Write の PID の 31% が 4（System）＝遅延書き込み。実際に書いた
				//	プロセスではなく、キャッシュを吐き出したカーネルが名乗る
				//	FileObject で Create と結び付けた分の 24% が別のファイルに当たる
				//	（ハンドルの再利用。誤った主体を付けることになる）
				//
				// 誤った主体は空欄より悪い（検知が「その利用者がやった」と数える）
				// ので付けない。24 時間の実績（2026-10-13、1.4.25）: 作成 98〜100%、
				// 削除 41〜42%、名前変更 25〜35%、書き込み 0%。
				//
				// 取れなければ空のまま。ETW センサーが無効な配備や、作成から
				// 時間が経った通知では空になる。**空文字を名前にしない**のは
				// 検知側が「空という名の利用者」として数え始めるため。
				deferred := false
				if action == "create" {
					// **PID も受け取る。** 以前は名前だけを取り、PID は 0 の
					// まま流していた。検証環境の Windows の file イベントは
					// 33,774 件すべて `pid: 0` で、引き当てに成功した行でさえ
					// そうだった —— 主体が分かっているのに、その半分を捨てて
					// いたことになる。
					//
					// ★★**当たらなければ、待ってから引き直す。**
					// ReadDirectoryChangesW の通知は ETW の CREATE より先に届く。
					// 実測 (2026-09-25, 1.4.18): 外れの標本 244 件の**全部**で、
					// 控えはあとから届いていた（中央値 619ms・最大 2,859ms）。
					// 即座に引いて諦めていたので、ほぼ全部を取りこぼしていた。
					//
					// **ここで待たない。** 待つとこのループ全体、つまりファイル監視
					// そのものが止まる。外れた create だけを待ち行列に渡し、
					// 残りはこれまでどおりすぐ送る。
					if name, pid, ok := takeFileActorNow(fullPath); ok {
						evt.Username, evt.PID = name, pid
					} else if c.deferrer != nil && c.deferrer.offer(evt, time.Now()) {
						deferred = true
					} else {
						// 待ち行列が溢れた（または無い）。**待たずに送る** ——
						// 取りこぼしは 1 件の外れで済むが、止めると全部が遅れる。
						if c.deferrer != nil {
							fileActorDeferredOverflow.Add(1)
						}
						noteFileActorMiss(lookupKeyFor(fullPath), fullPath)
					}
				} else if op, ok := fileOpForAction(action); ok {
					// **削除と名前変更も引く**（file_actor_ops.go）。ETW の
					// DeletePath / RenamePath がパスと PID を運ぶ。作成とは別の棚。
					//
					// 名前変更は RDCW が変更前と変更後を別々に届け、ETW が運ぶのは
					// 変更後だけなので、**変更前の 1 件は必ず外れる**。移動元の
					// 削除も同じ。誤った主体を付けるより空のまま送る。
					//
					// ★**3 つの枝は `attributeFileOp` にある**（file_actor_ops.go）。
					// ここからは `ReadDirectoryChangesW` のハンドルが要るので
					// 検査が届かず、**溢れの枝だけが見られていなかった**。
					deferred = attributeFileOp(c.deferrer, &evt, op, fullPath, time.Now())
				}

				// Never drop silently: a burst is exactly when the queue backs up, and
				// a burst is exactly what the ransomware detector needs. See EmitFile.
				//
				// 待ち行列に渡したものはここでは送らない（ワーカーが送る）。
				// **continue にしない** —— 下のオフセット前進を飛ばして無限ループになる。
				if !deferred {
					collector.EmitFile(ctx, out, evt, &c.dropped)
				}
			}

			if info.NextEntryOffset == 0 {
				break
			}
			offset += info.NextEntryOffset
		}
	}
}

// newNotifyBuffer は ReadDirectoryChangesW の受け取りバッファを返す。
//
// ★★**DWORD 境界に揃っていなければならない**（API の要件。揃っていないと
// ERROR_NOACCESS「Invalid access to memory location」で即座に失敗する）。
//
// 以前は `make([]byte, 65536)` だった。**[]byte の先頭は境界を保証しない。**
// しかもこの大きさはエスケープしないので**スタックに置かれ**、位置は
// watchDirectory のフレーム配置で決まる。1.4.19 までは偶然 8 の倍数だったが、
// 1.4.20 で watchDirectory に分岐を足しただけで末尾 3 にずれ、**全端末の
// ファイル監視が起動直後に止まった**（検証端末 2 台、2026-09-29 01:47 から
// file イベント 0 件。手元でも同じコードで再現し、アドレス mod 4 = 3 を確認）。
//
// uint64 の配列を裏に持たせれば、スタックでもヒープでも型が 8 境界を保証する。
// 配置の偶然に頼らない。
func newNotifyBuffer() []byte {
	const size = 65536
	backing := make([]uint64, size/8)
	return unsafe.Slice((*byte)(unsafe.Pointer(&backing[0])), size)
}

// stopWaitTimeout は、Stop が監視の終了を待つ上限。
//
// 待ちの取り消し自体はすぐ効くが、監視がイベントの処理中（最大 50 MB の
// ハッシュ計算）だと、次の周回で停止に気づくまで待つことになる。
var stopWaitTimeout = 5 * time.Second

// Stop cancels every pending ReadDirectoryChangesW and waits for the watchers
// to exit. Each watcher closes its own handle on the way out.
//
// ★★**ハンドルを閉じて待ちを解くのではありません。** 以前はそうしていて、
// コメントにも「閉じると待機中の ReadDirectoryChangesW がエラーで戻る」と
// 書いていましたが、**事実と違いました。** 同期ハンドル（FILE_FLAG_OVERLAPPED
// 無し）への I/O はファイルオブジェクト単位で直列化されており、待っている
// ReadDirectoryChangesW がそれを握っているので、別スレッドの CloseHandle は
// その待ちが終わる（= 次の変更が来る）まで戻りません。
// 手元の Windows で実測 (2026-09-29): 一時ディレクトリで Start し、最初の
// イベントを受けた後で Stop を呼ぶと、CloseHandle が戻らず試験が 10 分止まった。
//
// そこで CancelIoEx(h, nil) で、そのハンドルに対する待ちを（呼んだスレッドに
// 関わらず）取り消します。監視は ERROR_OPERATION_ABORTED で戻り、自分で閉じて
// 抜けます。
//
// **1 回の取り消しでは足りません。** 監視がイベントを処理している最中に
// 取り消すと、取り消す待ちがまだ無く、そのあと監視は次の呼び出しに入って
// また待ちます。stopping を見てから呼び出すまでの隙もあります。なので
// 監視が抜けるまで、間を置いて取り消しを繰り返します。
//
// stopWaitTimeout を過ぎても抜けない監視があれば error を返します。
// **その場合もハンドルは閉じません**（閉じると、上の理由で Stop が戻らなく
// なる）。監視は停止に気づいた時点で自分で閉じます。
func (c *WindowsFileCollector) Stop() error {
	c.mu.Lock()
	c.stopping.Store(true)
	watches := make(map[windows.Handle]chan struct{}, len(c.handles))
	for h, done := range c.handles {
		watches[h] = done
	}
	c.mu.Unlock()

	deadline := time.Now().Add(stopWaitTimeout)
	var stuck []windows.Handle
	for h, done := range watches {
		if !cancelUntilDone(h, done, deadline) {
			stuck = append(stuck, h)
		}
	}
	if len(stuck) > 0 {
		return fmt.Errorf("ファイル監視 %d 本が %s 以内に止まりませんでした"+
			"（CancelIoEx が待ちを取り消せていない可能性があります）", len(stuck), stopWaitTimeout)
	}
	return nil
}

// cancelUntilDone cancels pending I/O on h until done is closed or deadline
// passes. It reports whether the watcher exited.
func cancelUntilDone(h windows.Handle, done <-chan struct{}, deadline time.Time) bool {
	const retry = 50 * time.Millisecond
	for {
		// 待っている I/O が無ければ ERROR_NOT_FOUND。それは正常なので捨てる。
		_ = windows.CancelIoEx(h, nil)
		wait := time.Until(deadline)
		if wait <= 0 {
			select {
			case <-done:
				return true
			default:
				return false
			}
		}
		if wait > retry {
			wait = retry
		}
		select {
		case <-done:
			return true
		case <-time.After(wait):
		}
	}
}

// windowsHashFile computes MD5/SHA1/SHA256 of a file.
func windowsHashFile(path string) collector.FileHashes {
	// **os.Open は使いません。** FILE_SHARE_DELETE が付かないので、ハッシュを
	// 計算しているあいだ、他のソフトがそのファイルを rename / delete できません。
	f, err := openSharedRead(filepath.Clean(path))
	if err != nil {
		// 空のハッシュと「ハッシュを取れなかった」は、イベントに載ると
		// 同じ姿になります。**サーバのハッシュ IOC 照合は、一致しなかった
		// のではなく、照合するものが無かったのに黙って通します。**
		// スキーマを変えずにできる最低限として、まず記録します。
		slog.Debug("ファイルのハッシュを取れませんでした。"+
			"このイベントはハッシュ無しで送られ、ハッシュ IOC には当たりません",
			"path", path, "error", err)
		return collector.FileHashes{}
	}
	defer f.Close()

	sum, err := collector.HashOpenFile(f, collector.MaxFileEventHashSize)
	if err != nil {
		slog.Debug("ファイルを読み切れませんでした。"+
			"このイベントはハッシュ無しで送られ、ハッシュ IOC には当たりません",
			"path", path, "error", err)
		return collector.FileHashes{}
	}
	return sum
}

func winActionToString(action uint32) string {
	switch action {
	case fileActionAdded:
		return "create"
	case fileActionRemoved:
		return "delete"
	case fileActionModified:
		return "modify"
	case fileActionRenamedOldName, fileActionRenamedNewName:
		return "rename"
	default:
		return "modify"
	}
}
