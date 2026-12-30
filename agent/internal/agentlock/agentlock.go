// Package agentlock は「この端末で edr-agent は 1 つだけ」を機械的に保証する。
//
// ## なぜ要るのか（2026-09-16、WIN-ENDPOINT-01 で実測）
//
// `edr-watchdog` を `taskkill /F` で落とすと、SCM の復旧アクションが新しい
// ウォッチドッグを起こす。そのとき**エージェントが 2 つ走った**:
//
//	edr-agent    3200 15:45:51   ← 殺した旧ウォッチドッグ 6508 の子。親の死後も生き残った
//	edr-agent    3272 15:47:28   ← 新ウォッチドッグ 3856 が新たに起こしたもの
//	edr-watchdog 3856 15:47:28
//
// ウォッチドッグは自分の PID ファイルを書いて監督ループに入るだけで、**既に
// 走っているエージェントを一切見ていなかった**。エージェント側にも多重起動の
// 防止が無かった（`CreateMutex` / `flock` / PID ロックのいずれも 0 件）。
//
// 軽い話ではない:
//
//   - 同じエージェント ID で 2 プロセスが送る。端末の行は `ON CONFLICT (id)` の
//     upsert で増えないが、**イベントとハートビートが二重になる**
//   - 孤児は誰も監督していない。落ちても起こし直されない
//   - **自己更新が孤児に届かない。** ウォッチドッグは自分の子だけを止めて実体を
//     据え替えるので、孤児は古い実体のまま走り続ける
//   - 監督者を先に落とすのは攻撃の定石であり、SCM の復旧が動くのはまさにその後。
//     **#1090 の復旧設定が効いたときに、必ずこの筋を踏む**
//
// ## なぜ PID ファイルだけでは足りないのか
//
// PID ファイルは「誰が生きているか」を答えない。プロセスが落ちた後もファイルは
// 残り、PID は再利用される。**書かれた PID を検証せずに殺すのは、無関係な
// プロセスを殺すということ**である。
//
// そこで排他ロック (Unix は flock、Windows は LockFileEx) を identity の証明に
// 使う。ロックは**プロセスの死で OS が必ず解放する**ので、
//
//   - ロックが取れた   → エージェントは走っていない（残骸の PID ファイルは無関係）
//   - ロックが取れない → エージェントは確かに走っていて、その PID はファイルの中身
//
// が、こちらの後片付けに一切依存せずに成り立つ。PID の再利用でも誤判定しない
// ——再利用された無関係なプロセスはこのロックを握っていないからだ。
package agentlock

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// LockFileName は dataDir 直下に置くロック兼記録ファイルの名前。
//
// **dataDir (= 設定ファイルのディレクトリ) に置く。** エージェントと
// ウォッチドッグが引数無しで一致させられる場所はここしかない
// （ウォッチドッグの `--pidfile` は旗で変えられる）。`.update-pending` など
// 両者が既に共有している印と同じ置き場でもある。
const LockFileName = "edr-agent.lock"

// ErrHeld は他のエージェントが既にロックを握っているときに Acquire が返す。
var ErrHeld = errors.New("別の edr-agent が既に実行中です")

// Path はロックファイルの絶対パスを返す。
func Path(dataDir string) string {
	return filepath.Join(dataDir, LockFileName)
}

// Holder はロックを握っているプロセスの記録。ロックが取れなかったときに
// 「誰を止めればよいか」を答えるためだけに存在する。
type Holder struct {
	PID int `json:"pid"`
	// Exe はロックを取った時点の os.Executable()。ロックが identity の主たる
	// 証明で、これは**殺す直前の二重確認**に使う（OS から実体パスを引けた
	// うえで食い違ったら、殺さない）。
	Exe       string    `json:"exe"`
	StartedAt time.Time `json:"started_at"`
}

// Handle は保持中のロック。Release されるまで握り続ける。
//
// **fd を開いたままにすることがロックの本体である。** 閉じると Unix の flock は
// 解放され、Windows のバイト範囲ロックも消える。エージェントは終了まで
// これを手放してはならない。
type Handle struct {
	f *os.File
}

// Acquire は dataDir のロックを取り、自分の記録を書き込む。
// 既に他のエージェントが握っているときは ErrHeld を返す。
func Acquire(dataDir string) (*Handle, error) {
	if dataDir == "" {
		return nil, errors.New("dataDir が空です")
	}
	path := Path(dataDir)
	f, err := openLockFile(path)
	if err != nil {
		return nil, fmt.Errorf("ロックファイルを開けません (%s): %w", path, err)
	}
	ok, err := tryLock(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("ロックの取得に失敗しました (%s): %w", path, err)
	}
	if !ok {
		f.Close()
		return nil, ErrHeld
	}

	h := &Handle{f: f}
	exe, _ := os.Executable()
	rec := Holder{PID: os.Getpid(), Exe: exe, StartedAt: time.Now().UTC()}
	if err := h.write(rec); err != nil {
		// **書けなかったのなら、前の世代の記録を読ませてはならない。**
		//
		// 記録が書けなくてもロック自体は握れているので、ここで諦めはしない
		// （多重起動の防止という主目的は果たせる）。だが Release はファイルも
		// 中身も消さないので、**書き損じた場合そこには前の世代の JSON が
		// 無傷で残る。** 残したまま返すと、次に Peek した者は「ロックは今の
		// 世代が握っているのに、中身は前の世代」という食い違いに気づけず、
		// StopExisting が**再利用されているかもしれない他人の PID** を
		// 相手に terminate → kill まで進む。殺す直前の実体突き合わせは
		// 受け止めてくれるとは限らない —— OS から実体パスを引けないときは、
		// 記録を信頼できる前提で意図的に止めに進む設計だからだ。
		//
		// 読めない記録は「誰か分からないので殺さない」(ActionRefused) に
		// 合流する。**空の方が安全**なので、潰してから返す。
		h.invalidateRecord()
		return h, fmt.Errorf("ロックは取得しましたが記録を書けません: %w", err)
	}
	return h, nil
}

// truncateFile はテストから差し替える。**Truncate だけが失敗する状況は、
// 注入しないと作れない** —— O_RDWR で開けた直後なので、実際に踏むのは
// 狭い条件に限られる。だが下の不変条件はその狭さに依存していない。
var truncateFile = (*os.File).Truncate

// invalidateRecord は記録を「読めない」状態にする。
//
// **Truncate を撃ち直すだけでは足りない。** 問題になるのは Truncate 自身が
// 失敗したときで、そこで同じ呼び出しを繰り返しても同じ理由で失敗する。
// 先頭 1 バイトを壊せばファイル全体が JSON として解釈できなくなるので、
// 切り詰められなくても記録は読めなくなる。
//
// 失敗しても報せる先が無い（呼び出し側は既に別の失敗を返す途中）。ここで
// できることを全部試したうえで戻る。
func (h *Handle) invalidateRecord() {
	if h == nil || h.f == nil {
		return
	}
	if err := truncateFile(h.f, 0); err == nil {
		return
	}
	_, _ = h.f.WriteAt([]byte("!"), 0)
}

func (h *Handle) write(rec Holder) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// 先に切り詰めるのは、**前の記録が新しい記録より長いとき、末尾が
	// ゴミとして残る**ため。入れ替えると（WriteAt のあとに 0 へ切り詰めると）
	// 正常経路で記録そのものが消える —— TestPeek と TestStopExisting が
	// そこを押さえている。
	//
	// なお「書き損じたとき前の世代の記録を残さない」という安全性は、この
	// 順序には依存していない。そちらは Acquire が invalidateRecord を
	// 呼ぶことで担保している（順序をどう変えても成り立つ）。
	if err := truncateFile(h.f, 0); err != nil {
		return err
	}
	if _, err := h.f.WriteAt(b, 0); err != nil {
		return err
	}
	return h.f.Sync()
}

// Release はロックを解放する。ファイルは消さない ——
// **消すと、消した後に他プロセスが作り直した別 inode を掴む隙ができる。**
// 中身が残っていても Peek はロックの有無で判断するので害は無い。
func (h *Handle) Release() error {
	if h == nil || h.f == nil {
		return nil
	}
	err := unlock(h.f)
	if cerr := h.f.Close(); err == nil {
		err = cerr
	}
	h.f = nil
	return err
}

// Peek は「今エージェントが走っているか」を、こちらが握ることなく調べる。
//
// **held と err は別々の問いに答える。** held はロックの有無で、ここが答えられ
// なかったときだけ held=false と err が同時に返る。held=true のまま err が
// 返るのは「握られているのは確かだが、保持者の記録が読めない」場合で、
// holder は nil になる —— 誰を止めればよいか分からない、という**それ自体が
// 呼び出し側の判断材料**なので、握りつぶさずに理由ごと返す。
func Peek(dataDir string) (holder *Holder, held bool, err error) {
	path := Path(dataDir)
	// **問うだけのときは作らない。**
	//
	// ここは監視のたびに呼ばれ、エージェントを一度も起こしていない端末でも
	// 呼ばれる。作りに行くと、答えを得るためだけに dataDir へファイルを置く
	// ことになるし、置き場に書けない端末では「走っていない」という答えすら
	// 返せなくなる。無ければ、誰もそれを握れない ——「走っていない」で確定する。
	f, err := openExistingLockFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("ロックファイルを開けません (%s): %w", path, err)
	}
	defer f.Close()

	ok, err := tryLock(f)
	if err != nil {
		return nil, false, fmt.Errorf("ロックの確認に失敗しました (%s): %w", path, err)
	}
	if ok {
		// 取れた = 誰も走っていない。**すぐ返す。**掴んだままにすると、
		// この直後に起動するエージェントがロックを取れない。
		_ = unlock(f)
		return nil, false, nil
	}

	rec, rerr := readHolder(path)
	return rec, true, rerr
}

// readHolder は記録を読む。読めない・壊れている場合は理由ごと返す。
func readHolder(path string) (*Holder, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("保持者の記録を読めません (%s): %w", path, err)
	}
	var rec Holder
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("保持者の記録を解釈できません (%s): %w", path, err)
	}
	if rec.PID <= 0 {
		return nil, fmt.Errorf("保持者の記録に有効な PID がありません (%s)", path)
	}
	return &rec, nil
}
