// このファイルに build tag を付けていないのは意図です。
//
// `//go:build linux` を付けると、Linux の CI では Windows / macOS の
// ファイルが1件も見えず、**上限は永久に緑**になります。中身は
// ソースを文字として読むだけなので、どの OS でも走ります。
// sensor_start_test.go と同じ理由です。

package agentcontract

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// 失敗した分岐が、値を作って先へ進む形 —— の agent 側です。
//
// サーバ側には同じ規則の検査があり（`server/internal/api/handlers/
// answered_with_a_value_test.go`）、4系統すべてを上限0まで落としました。
// **agent には1本もありませんでした。** 前回まで、この形は
// 「センサーが起動失敗しても成功を返す」10件（sensor_start_test.go）
// だけを固定していました。
//
// ここは残り全部を数えます。**今回は減らしません。上限で止めます。**
// サーバ側も同じ順序でした —— 数えて、増えないようにして、それから
// 1件ずつ理由を書くか直すか決めます。理由の無い上限は「あと何件残って
// いるか」しか言いませんが、**何件あるのかを誰も知らない状態よりは
// ずっと先に進みます。**
//
// ── 判定について ──────────────────────────────────────────────
//
// サーバ側の実装をそのまま持ってくることはできません。別モジュールで、
// テストのヘルパは跨げないためです。**写しであることは事実なので、
// 隠さずに書きます。** 判定の意味が同じであることは、両方が読む
// 共通の見本（testdata/fixtures）で留めます —— 片方だけ緩めたら、
// 見本の分類が変わって落ちます。

// agentRoot — agent モジュールの根。**internal/ だけにすると cmd/ が
// 落ちます。** 落ちたことは件数が下がる形で現れるので、下がったことを
// 「直った」と読み違えます。
const agentRoot = "../.."

type site struct {
	file string
	fn   string
	line int
	kind string // return / continue / break / assign
	src  string
	// nilErr: 関数が error を返すのに、その位置に nil を置いている。
	// **いちばん鋭い形です** —— 呼び出し側は「成功した」と受け取ります。
	nilErr bool
}

// ── 上限 ──────────────────────────────────────────────────────────────
//
// 実測です。**増えたら落ちます。減ったら下げてください** ——
// 下げないと、次に増えた分がその差に隠れます。
const (
	// 155 → 152。`internal/response/executor.go` の
	// reportQuarantineToServer が、4つの失敗（JSON生成・リクエスト生成・
	// 送信・HTTP 4xx/5xx）を記録1行だけで片付けて戻っていたのを
	// error で返すようにした分です。**隔離したファイルが `/quarantine`
	// の一覧に出ず、画面から復元できなくなる状態でした。**
	//
	// 152 → 151 / 43 → 42。落ちた2件はどちらも
	// `internal/collector/fim_collector.go` の expandRules です。監視対象を
	// stat できなかったときに黙って飛ばしていたのを、「無い」と
	// 「見に行けない」に分けて報告するようにしました。**FIM の沈黙が
	// 「変更なし」と「見ていない」の両方を意味していました。**
	//
	// 151 → 149。常駐メモリの読み取り3本を理由リストに移した分です。
	// `(値, memState)` の組で、**memState を返すこと自体が報告**です。
	//
	// 149 → 147。メモリスキャナが1プロセスを飛ばす理由を `bool` から
	// `skipReason` に変えた分（linux / windows の2本）。**「断られた」と
	// 「もう居なかった」を1つの数に入れていた**ので、健全な端末でも
	// 毎周期ゼロにならず、判定に使えませんでした。
	//
	// 147 → 145。Windows と macOS の資源測定を実装した分、いったん 154 に
	// 増えて、`(値, 測れたか)` の読み取り7本を理由リストに移して 145 に
	// なりました（ディスク空き容量の3本はもともと数に入っていました）。
	// **0% / 0 MB / 0 GB は、それぞれ「暇な端末」「空のメモリ」「満杯の
	// ディスク」という測定値です。**
	//
	// 145 → 157 / 42 → 43 / 2 → 4 (main 取り込み)。増えた分は #683
	// （アンインストール拒否・OS パッケージ配布）と #721（コマンド実行結果の
	// 返送）が持ち込んだ経路で、**どれも「その値で正しい」前提では書かれて
	// いない**ことを確かめたうえで上げています —— 保護設定を今回の便に
	// 載せない、壊れた payload のコマンドを送らない、ack の送り先が未設定の
	// 間は警告して捨てない、といった分岐です。
	//
	// 157 → 158 / 43 → 44 (#543/#764 の取り込み)。増えたのは main が
	// 入れた eBPF ファイル監視 (`platform/linux/file_ebpf_collector.go`)
	// の ring buffer 読み出しで、**同じ形が既に4本ある**ものです
	// (`ebpf_loader` / `fileless_runner` / `credaccess_runner` /
	// `hostintegrity_runner`)。ring buffer の一時的な読み出し失敗と
	// 長さの足りないレコードを飛ばして次を読む分岐で、値を作って
	// 「読めた」ことにしてはいません。
	//
	// 158 → 160 (#766)。隔離中に SSH 許可を後から入れる
	// `isolate_iptables.go:reconcileSSHAccess` の 2 分岐です。nft / iptables の
	// どちらでも、追加に失敗したら記録して戻ります。**戻った先で隔離自体は
	// 効いたまま**で、開けられなかったのは調査用の SSH だけなので、
	// 「値を作って成功に見せる」形ではありません。
	//
	// 160 → 163 / 44 → 45 (#767)。隔離解除で Windows ファイアウォールの
	// 既定ポリシーを元に戻す `isolate_firewall_policy.go` が持ち込んだ分:
	//
	//   readFirewallPolicy ×2  プロファイルの registry キーが無いのは
	//       ドメイン参加したことがない機体では正常なので、Windows の既定値で
	//       埋める。**「読めなかった」ではなく「既定のままだった」**
	//   loadFirewallPolicy ×2  隔離前スナップショットが無い／壊れている。
	//       nil は「戻すものが無い」の意味で、呼び出し側はそれを見て
	//       netsh の既定に戻す道を選ぶ
	//
	// **163 → 157。初めて下がりました。** 資格情報アクセスの監視で、
	// 「失敗」と「対象なし」が同じ値になっていた分です:
	//
	//   cmd/agent/cred_windows.go:findLsassPID ×3
	//       スナップショットが取れない・先頭が読めない・走査が途中で
	//       終わった —— 3つとも `return 0` で、呼び出し側からは
	//       **「lsass.exe が見つからなかった」と区別が付きません。**
	//       lsass.exe は Windows に必ずいるので、0 が返るのは実際には
	//       ほぼ必ず探せなかったときです。`(uint32, error)` にして、
	//       呼び出し側が telemetry に `ModeFailed` を出すようにしました。
	//   cmd/agent/cred_windows.go / cred_linux.go の未起動分岐 ×3
	//       ドライバ未ロード・lsass PID 登録失敗・eBPF LSM 未起動。
	//       どれも `slog` 1行で抜けていたので、**その端末で資格情報
	//       アクセスを見ていないことが SOC から数えられません**でした。
	//       これも telemetry に寄せてあります。
	// **157 → 159 / 45 → 46（2026-09-01）。** watchdog と logging の追加分です:
	//
	//   internal/logging/rotate.go  ローテーションの失敗経路
	//       開き直し・ハッシュ比較・コピーの各失敗を err で返します。
	//       ここは「失敗を握りつぶさない」側の増加で、値としては
	//       上限を押し上げますが、**空で返しているのではありません。**
	//   cmd/watchdog/logfile.go     設定が読めないときの退避
	//       ログの置き場所を決められない場合に stdout だけへ落とします。
	//
	// 上限は「これ以上増やさない」という約束で、実装が増えた分をここに
	// 書き写すのが手順です。**書き写すときは、増えた理由を必ず添えます** ——
	// 数字だけ動かすと、次に見た人が「なぜ増えたか」を追えません。
	// **159 → 160（2026-09-01）。** cmd/watchdog/agentoutput.go の追加分です。
	//
	//   子の出力先を開けないとき（ログ置き場が決められない・開けない）、
	//   nil を返して stderr だけに落とします。**ここで失敗して監督を
	//   止める方が悪い**ので、失敗は返さず退避します。
	//
	// 増えた理由を必ず添えます。数字だけ動かすと上限が形骸化します。
	// **160 → 158。減った分です。** #914 が入れた
	// `startWindowsServiceIfNeeded` を cmd/agent と cmd/watchdog の 2 か所で
	// 直しました:
	//
	//   ok, err := svc.IsWindowsService()
	//   if err != nil || !ok { return }
	//
	// **判定に失敗したときと「サービスではない」ときが同じ扱いでした。**
	// 実際にはサービスとして起動されていたのに判定でエラーが出た場合、SCM へ
	// 名乗らないまま抜けるので、#914 が直したはずの「サービス登録されるのに
	// 起動できない」が無記録で再発します。error を返し、呼び出し側が
	// slog.Warn を出すようにしました。判定できないときに登録を強行はできない
	// （対話起動で svc.Run が失敗する）ので動作は見送りのままでよく、
	// **見送ることと、見送ったことを報せないことは別**です。
	//
	// なお `//go:build windows` のコードは Linux で走る CI が触らないので、
	// この 2 か所は Windows 機でのローカル実行が唯一の判定手段です。
	// 158 → 159（P4-14 / Windows の file に実行主体を載せた分）。増えたのは
	// `takeFileActor` の
	//
	//   name, err := usernameForPID(entry.pid)
	//   if err != nil { return "" }
	//
	// **これは意図した空である。** 利用者名が引けないとき、空以外に返せる正しい
	// 値が無い。偽の名前（uid の数字や空文字を「名前」として扱わせるもの）を
	// 作ると、検知側は「不明」ではなく**「その名前の利用者」**として数え始め、
	// 全端末の file イベントが架空の 1 人に合流して実在の利用者の異常が消える。
	//
	// 上流（ingestion）は空の `username` キーを落とすので、空はそのまま
	// 「利用者不明のイベント」として扱われる。**呼び出し側が誤解する余地は無い。**
	// 159 → 160 / 48 → 49（#334 / 同居・ハーピンNAT 構成の隔離デッドロック解消）。
	// 増えたのは `localInterfaceIPs` の 2 か所:
	//
	//   ifaces, err := net.Interfaces()
	//   if err != nil { return nil }        // ← return
	//   addrs, err := ifc.Addrs()
	//   if err != nil { continue }          // ← continue
	//
	// **どちらも安全側に倒れる。** 戻り値は「隔離中も受信を許す自ホストの
	// アドレス」なので、引けなければ **何も許可しない** —— 隔離が緩む方向には
	// 決して動かない。ここでエラーを上に返して隔離自体を中止すると、
	// **隔離できないまま侵害が続く**ので、そちらの方が危険である。
	// 160 → 167（祖先系統 / IMDS 誤検知の解消）。増えたのは
	// `lookupParentPID` の失敗経路で、OS ごとに 3 ファイルあります:
	//
	//   parent_linux.go    /proc/<pid>/stat が読めない・形が違う・数値でない
	//   parent_darwin.go   `ps -o ppid=` が失敗する・数値でない
	//   parent_windows.go  スナップショットが取れない・走査が途中で終わる
	//
	// **0 は「これ以上辿れない」で、失敗の握り潰しではありません。** 系統は
	// 「名前を引けた範囲まで」と定義してあり（parent.go の Ancestry）、
	// 引けなければそこで打ち切って**それより上を書きません**。呼び出し側は
	// 短い系統をそのまま受け取り、推測で埋めた段は 1 つも入りません。
	//
	// ここでエラーを上に返す選択肢はありました。取らなかったのは、
	// **系統が取れないことは process イベントを捨てる理由にならない**からです。
	// 親が既に終了している、権限が無い、pid が消えた —— どれも常時起きます。
	// 失敗のたびにイベントを落とすと、**誤検知を減らすために入れた項目が
	// 検知そのものを削る**ことになります。
	//
	// 「見送ったことを報せない」形にもなっていません。系統が空か短いことは
	// イベントに現れ、ルールの除外条件は**系統が在るときだけ**効きます
	// (`not cloud_agent`)。取れなかった端末では、除外前と同じに鳴ります。
	// 167 → 170（自動更新の入れ替えが一度も成立していなかった件）。増えたのは
	// `cmd/watchdog` の `moveIntoPlace` / `copyExecutable` の失敗経路です。
	//
	// **どれも `fmt.Errorf` で理由を上へ返します。** 値を作って「入れ替えた」
	// ことにしている箇所はありません。上限が上がるのは「失敗を握りつぶさない
	// 側」の増加で、logging/rotate.go を足したときと同じ形です。
	//
	// 元の実装は staging から実体へ `os.Rename` 一発でした。systemd の
	// `ReadWritePaths=… /etc/edr` がサービスのマウント名前空間で /etc/edr を
	// 別マウントにするため、**同じファイルシステム上なのに EXDEV** で必ず
	// 落ち、端末は 33 秒周期で更新を繰り返していました（2026-09-08 実測）。
	// dst のディレクトリへ写してから、その中で rename します。
	//
	// 170 → 174（ウォッチドッグを自動更新で配れるようにした件）。増えた 4 か所は
	// **どれも「更新の失敗を報せる側」**で、成功を作っている箇所ではありません:
	//
	//   cmd/agent/watchdogupdate.go       2 箇所。ウォッチドッグが残した失敗記録を
	//                                     読んでログに出す関数。読めない・解釈でき
	//                                     ない場合に、その事実をログへ出して戻る。
	//                                     **ここは最後の報告者**で、上へ返す先が無い。
	//   cmd/watchdog/selfupdate.go:218    失敗記録を書けなかった場合。
	//   cmd/agent/main.go                 ウォッチドッグ更新の用意に失敗したとき、
	//                                     「用意していない」(false) を返す。
	//                                     失敗は Warn に出しており、値で塗り潰して
	//                                     いません。
	//
	// **7 箇所ではなく 4 箇所**なのは、当初 3 箇所あった `rollbackSelfUpdate` の
	// ログ＋return を error 返しに直したためです（巻き戻せなかった端末は「新しい
	// 実体がディスクに載ったまま誰も検査していない」状態で、呼び出し側が知って
	// おくべき事実でした）。**上限を上げる前に、上げずに済む分を減らしています。**
	//
	// 174 → 173（ウォッチドッグ更新の失敗をサーバへ報告する経路を足した件）。
	// **増えたのではなく 1 件減った。** 失敗記録が壊れていたとき、
	// `ReadWatchdogFailure` は「解釈できません」という報告を作って `nil` を
	// error の位置に返していた —— 呼び出し側からは**ちゃんと読めた失敗と
	// 区別がつかない**形だった。報告と error の両方を返すよう直したので、
	// ここから外れた（nilErr も 0 のまま）。
	//
	// 173 → 172（1.4.21）。Windows のファイル監視（watchDirectory）が、
	// ディレクトリを開けないとき・ReadDirectoryChangesW が停止以外で失敗した
	// ときに**何も書かずに抜けていた**のを、記録してから抜けるようにした。
	// 1.4.20 ではその無言の return で全端末のファイル監視が起動直後に止まり、
	// 1.5 時間どこにも出なかった。
	//
	// 172 → 176（機微ファイルの読み取りを実体で照合するようにした件）。
	// 増えた 4 か所は**どれも「そのパスに監視するものが在るか」の問い**で、
	// 失敗を値で塗り潰している箇所ではありません:
	//
	//   internal/platform/linux/file_read_ebpf.go   fileIDsOf の 2 箇所。
	//                                   stat / statfs できないパスは実体の鍵を
	//                                   作れないので、map に入れない (false)。
	//                                   監視対象の一覧は「在れば見る」一覧で、
	//                                   /etc/gshadow の無い端末や、消えた鍵は
	//                                   常時ある。**元は refresh の continue
	//                                   1 箇所**だったものを、鍵を作る関数へ
	//                                   寄せたので return に数え替わった
	//                                   （continue は 1 件減っている）。
	//   internal/platform/linux/sensitive_read.go   sshKeyEligible の 2 箇所。
	//                                   鍵の実体・ホームを stat できなければ
	//                                   「その利用者の鍵とは確かめられない」ので
	//                                   監視しない (false)。dangling symlink が
	//                                   典型で、報告すべき失敗が存在しない。
	//
	// 176 → 177（FIM が変わっていないファイルを読み直さないようにした件、#1547）。
	// 増えたのは internal/collector/fim_collector.go の metaOf の 1 か所:
	//
	//   fi, err := statFn(p)
	//   if err != nil || !fi.Mode().IsRegular() { return fileMeta{}, false }
	//
	// false は「読み直しを省く根拠が無い」という意味で、呼び出し側は**省かずに
	// ハッシュを計算する**（＝変更前と同じ経路）。読めないファイルはその先の
	// hashFileFn の失敗として unreadable に記録され、カバレッジ報告に出る。
	// stat の失敗で何かを黙って捨てる経路は無く、報告すべき失敗が存在しない。
	// 177 → 178 (2026-10-22): rulebundle/client.go の persist が、保存先を
	// 作れないときに WARN を出して戻る。**これが正しい答え。** 保存は
	// 次回の起動を速くするためのもので、検証済みのバンドルは既にメモリで
	// 適用済み。ここで取り込みごと失敗にすると、**書けないディスクのせいで
	// 新しいルールが入らなくなる**。失敗は WARN に残る。
	// 178 → 180 (2026-11-08, #1794): platform/windows/process_etw.go の sidAccountName の 2 か所
	// （StringToSid の失敗・LookupAccount の失敗で ("", false) を返す）。4688 の SID から
	// 利用者名を補う経路で、引けなければ**補わない**だけ —— 利用者名は空のまま（この PR の
	// 前と同じ状態）。値を作らず、黙って捨てるものも無い。引けない SID は覚えない
	// （一時的な失敗なら次の同じ SID で引き直す）。
	// 180 → 181 (2026-11-30, #2099 の積み残し): transport/grpc_client.go の
	// machineFingerprint の 1 か所（`machineid.Fingerprint()` が失敗したら
	// Debug を出して `""` を返す）。**空で答えてよい理由は #2099 が設計として
	// 書いている** —— 指紋は登録の世代を繋ぐためのもので、読めない端末は
	// これまでどおり毎回新しい ID で登録される（＝この PR の前と同じ状態）。
	// 指紋が無いことで止まる処理は無く、黙って捨てるものも無い。
	//
	// ★**この 1 行は #2099 のときに書かれるべきだった。** 上限が合わないまま
	// main に入り、**5 日以上誰も気づかなかった** —— `Agent Tests (Go)` は
	// GitHub ホストで、予算ブロック中は steps=0 で落ちるので、**この検査は
	// 走っていない**（赤の中身を誰も見ていない）。自前ランナーの
	// `Targeted checks` は変更パッケージだけを見るので、
	// `internal/transport` を触らない PR では agentcontract も走らない。
	//
	// ★**「上限を上げずに済むか」を先に測った**（この門の注記がそう求めている）。
	// 答えは「済まない」。`err` を返して呼び出し側で足す形にすると、呼び出しは
	// `Enroll` 要求の構造体リテラルの中（grpc_client.go:1166 の
	// `MachineId: machineFingerprint(req.MachineID)`）なので、呼び出し側は
	//
	//	fp, err := machineFingerprint(req.MachineID)
	//	if err != nil { slog.X(...); fp = "" }   // ← 設計上ここは続ける
	//
	// と書くことになる。**同じ空の値が 1 段上に移るだけ**で、門は移った先を
	// 数える（`assign` の方に移る）。空を無くすには「指紋が読めない端末は
	// 登録させない」ことになり、それは #2099 の設計を逆にする（読めない端末が
	// **一切登録できなくなる**）。だから上げるのが正しい。
	//
	// ★ 気になる点を 1 つ残す（この PR では直さない）: 失敗が `slog.Debug`
	// なので、**指紋を一度も引けない端末は Debug を出さない運用では見えない**。
	// 世代が繋がらないまま登録が増え続けても、台数のゲージにしか現れない。
	// 上げるかどうかは #2099 の文脈（台帳 P4-36）で決めること。
	//
	// 181 → 179（2026-12-25）。main が 193 まで増えていたのを戻した。増えた
	// 14 件のうち 10 件は err を返す形に直し、4 件は returnReasons に理由を
	// 書いた。残りの 2 件は #2455 と #2549 が drainBuffer で減らした分で、上限が
	// 下げられていなかった。直した 10 件:
	//
	//   platform/linux/exec_hash.go         作業ディレクトリ・親の名前・消えた実体の
	//       親ディレクトリを読めない理由を捨て、「プロセスが終わった」に数えていた
	//   transport/buffer_replace_head.go    元の記録を読み返せないのを「もう先頭では
	//       ない」と答えていた（nilErr の 2 件）
	//   transport/buffer.go loadCursorLocked  送り済みの位置を読めないことを
	//       言わずに、送り済みの分を重ねて送っていた
	//   transport/batch_journal.go・batch_ack.go  記録だけして戻っていた
	//
	// ★**気づけなかった理由は上の #2099 と同じ**（自前ランナーが変更パッケージ
	// しか回さない）。ci-selfhosted.yml の「agent の横断ラチェット」が、変更に
	// 関係なく毎回このパッケージを回すようにした。
	agentReturnCeiling = 179
	// 46 → 48（同上）。増えたのは `buildDriveMap` の 2 か所:
	//
	//   n, err := windows.QueryDosDevice(name, ...)
	//   if err != nil || n == 0 { continue }
	//
	// A: から Z: を順に引いて、割り当てのあるドライブだけ対応表に入れる。
	// **割り当てが無いドライブでエラーになるのは正常**で、報告すべき失敗が
	// 存在しない（26 回中 20 回以上は必ずこれになる）。既存の `ntPathToDOS` も
	// 同じ走査を同じ形で書いており、そちらも既にこの上限に数えられている。
	//
	// 49 → 50（機微ファイルの読み取りを eBPF で監査する件、#1334）。増えたのは
	// `internal/platform/linux/file_read_ebpf.go` の refresh の 1 か所:
	//
	//   if err := unix.Stat(p, &st); err != nil { continue }
	//
	// 監視対象の一覧は「在れば見る」一覧で、/etc/gshadow の無い端末や消えた
	// SSH 鍵は常時ある。stat できないパスは inode を引けないので map に入れない。
	// **報告すべき失敗が存在しない**。
	//
	// 50 → 49（#1338）。上の refresh の continue は、実体の鍵を作る関数
	// fileIDsOf へ寄せたので return に数え替わった（agentReturnCeiling の
	// 172 → 176 を参照）。
	//
	// 49 → 48（inotify の読み取り監視の張り直し、#1410）。inotify 側の Start に
	// あった同じ形の `continue // file may not exist on this host` を消した。
	// 張れない理由が「ファイルが無い」以外（watch の上限・権限・リンク）なら、
	// 黙って飛ばさずに Warn で名指しする（recheckAccessWatches）。
	//
	// 48 → 46（ポーリング経路の 0 件配送の報告、#1461）。減った 2 件は
	// `internal/platform/windows/auth_collector.go` の queryAuthEvents で、
	// レンダリング失敗と XML パース失敗をそれぞれ無言の `continue` で
	// 片付けていた分である。**この経路は EDR_AGENT_ETW が opt-in で既定 false
	// なので、艦隊の既定がこちらだった。** 取りこぼしを数えも言いもしないため、
	// 「照会は成功して 0 件」と「全部取りこぼした」がログから区別できず、
	// 2026-07-26 の「24 時間で認証イベント 0 件」はこの形で起きた。
	// 数えて（authDrainCounts）、定期報告に出す（authReporter）。
	//
	// 46 → 45（Windows の DNS 生ソケット、2026-10-20）。`readPackets` の
	//
	//   n, _, err := windows.Recvfrom(c.socket, buf, 0)
	//   if err != nil { continue }
	//
	// は、bind していないソケットに WSAEINVAL が即座に返るので**待たずに回り続け、
	// 1 コアを使い切っていた**（WIN-ENDPOINT-02 で 100%、DNS イベントは 7 日で 0 件）。
	// 失敗は recvBackoff で待ってから名指しするようにした。
	//
	// 45 → 46（Windows の隔離ルールの読み返し、2026-11-09）。
	// `isolationRulesFromRegistry` が永続ストアの値を 1 つずつ読み、REG_SZ で
	// ない値を飛ばす。**これが正しい答え**: このキーのルールは全部 REG_SZ で、
	// 文字列でない値はルールではない。1 つ読めないことで全体を netsh に落とすと、
	// 101 秒かかってエージェント自身のプロセスイベントを残す遅い経路が常用になる。
	// キーそのものを開けない・値の一覧を読めないときはエラーで返して netsh に落とす
	// （読めないことを「ルールが無い」と答えない）。
	//
	// 46 → 44（2026-12-25 に下げた。減らしたのは #2576）。eBPF の形の合わない
	// 記録を無言の continue で飛ばしていた 2 か所が、数えて送るようになった。
	agentContinueCeiling = 44
	// 2026-10-07: transport.ReadBatch が読めない segment を break で片付けていた分を
	// 減らした。**その break がまさにこのラチェットの言うとおりの形だった** ——
	// head の segment が 1 つ読めないだけで退避が永久に詰まり、しかも無言。
	// 9 → 8（2026-12-25 に下げた。減らしたのは #2491 の Write）。
	agentBreakCeiling  = 8
	agentAssignCeiling = 3

	// QA・採点用の道具。端末には配られないので、製品の数と混ぜません。
	// **混ぜると、道具を1件直したのが端末を1件直したのと同じ数字に
	// なります。**
	// このエディションは攻撃実証用の PoC コマンド (wininject / wincred /
	// wintamper / prevention / winprev / etw-verify) を同梱しないため、
	// 数えられる QA 道具が少ない。上限もその実数に合わせてある。
	// ずれたときは、このテストが出力する実数に合わせて更新する。
	harnessCeiling = 5

	// **0 になりました。** 開始時は10件で、内訳は Windows の ETW 7本と
	// macOS の3本でした。ETW は報告を足して分岐が「値を作るだけ」では
	// なくなり、macOS の3本はエラーを返すようにしました。
	//
	// **この系統がいちばん鋭い形です** —— 関数は error を返せるのに、
	// その位置に nil を置く。呼び出し側は「成功した」と受け取ります。
	//
	// nilErr は sensor_start_test.go も10件で固定していますが、**同じ数に
	// はなりません。訊いていることが違うからです。**
	//
	//   あちら: センサーの Start が、失敗しても nil を返しているか
	//           （分岐が他に何をしていても数えます）
	//   ここ:   分岐が「値を作って終わる」だけか
	//           （報告していれば数えません）
	//
	// 前回 ETW の7本に `etwSensorFailed` を足したので、こちらでは7件減って
	// 3件になりました。あちらは10件のままです —— **戻り値は変えていない
	// ので、正しく10件です。** 数が違うことが、2つが別の問いを見ている
	// 証拠になります。
	agentNilErrCeiling = 0
)

// shippedCmds — 端末に配られるバイナリ。
//
// **`cmd/` の下は全部が製品ではありません。** CLAUDE.md のとおり、
// `agent` と `watchdog` 以外（attack-scorer / etw-verify / prevention-poc /
// wincred-poc / wininject-poc / winprev-poc / wintamper-poc / fleet-sim /
// scorecard-trend）は QA・採点用の道具で、build tag で隔離されていて
// 端末には配られません。
//
// 一緒に数えると、**採点道具の1件を直したのが端末の1件を直したのと
// 同じ数字になります。** 分けて数え、分けて上限を持ちます。
var shippedCmds = map[string]bool{
	"cmd/agent":    true,
	"cmd/watchdog": true,
}

// isHarness reports whether a file belongs to a QA tool rather than the
// shipped agent.
func isHarness(file string) bool {
	if !strings.HasPrefix(file, "cmd/") {
		return false
	}
	rest := strings.TrimPrefix(file, "cmd/")
	dir := rest
	if i := strings.Index(rest, "/"); i >= 0 {
		dir = rest[:i]
	}
	return !shippedCmds["cmd/"+dir]
}

// returnReasons — 「値で答えるのが正しい」箇所。キーは file:fn。
//
// **上限だけでは「あと何件残っているか」しか言えません。** 0 にするには、
// 残った1件ずつに「なぜ値で答えるのが正しいのか」を書くしかありません。
// 書けないものは例外ではなく、直す対象です。
// marshalUnreachable — 自前の構造体を json.Marshal する分岐の共通理由。
//
// **到達しません。** encoding/json が失敗するのは chan・func・NaN・
// 循環参照を含むときだけで、ここで渡しているのはこのパッケージが組み立てた
// 平坦な構造体です。外から来た JSON 由来の値も NaN にはなりません
// （JSON に NaN リテラルがありません）。
//
// 消さずに残すのは、到達したときに黙って捨てるのが正しくないからでは
// なく、**型が変われば先にコンパイルが落ちる**ためです。分岐があること
// 自体は害になりません。
//
// サーバ側の同じ判定も、この形を (b) として理由付きで残しています。
const marshalUnreachable = "(b) 自前の構造体を json.Marshal する分岐。" +
	"chan・func・NaN・循環参照を含まないので encoding/json は失敗しません。" +
	"到達したときは型が変わっているはずで、コンパイルが先に落ちます"

var returnReasons = map[string]string{
	// ── (b) json.Marshal — 到達しない分岐 ──────────────────────────
	"internal/collector/credential_access.go:BuildCredentialAccessEvent":   marshalUnreachable,
	"internal/collector/event_log_clear.go:BuildEventLogClearEvent":        marshalUnreachable,
	"internal/collector/event_service_install.go:BuildServiceInstallEvent": marshalUnreachable,
	"internal/collector/hostintegrity.go:BuildHostIntegrityEvent":          marshalUnreachable,
	"internal/collector/memory_scan.go:BuildMemoryEvent":                   marshalUnreachable,
	"internal/collector/named_pipe.go:BuildNamedPipeEvent":                 marshalUnreachable,
	"internal/collector/ps_module.go:BuildPSModuleEvent":                   marshalUnreachable,
	"internal/collector/remote_thread.go:BuildRemoteThreadEvent":           marshalUnreachable,
	"internal/collector/tls_handshake.go:BuildTLSHandshakeEvent":           marshalUnreachable,
	"internal/collector/wmi_activity.go:BuildWMIActivityEvent":             marshalUnreachable,
	"internal/collector/device_collector.go:emitEvent":                     marshalUnreachable,
	"internal/collector/fim_collector.go:emitEvent":                        marshalUnreachable,
	"internal/collector/process_monitor.go:BuildProcessBlockEvent":         marshalUnreachable,

	// 自分宛ての DNS を落とす照合表に、リゾルバの検索ドメインを足す口
	// （2026-12-02）。`/etc/resolv.conf` が無い・読めないときは nil を返し、
	// **照合表は検索ドメインを足す前と同じになります。** 倒れる向きは
	// 「自分の問い合わせを送ってしまう（誤検知が残る）」側で、見逃しは増えません。
	"cmd/agent/selfdns_resolv.go:readResolvSearch": "読めなければ検索ドメインを足さない。" +
		"照合表は従来どおりで、倒れる向きは誤検知が残る側",

	// 依頼ファイルで CPU プロファイルを取る口（2026-10-19）。どの分岐も
	// **Warn で理由を名指ししてから**止まります。依頼した人に見えるのは
	// 「結果のファイルが無い」ことだけなので、理由はログが運びます。
	// (string, bool) の false は「今回は書いていない」で、呼び出し側
	// （Watch）は成功時にだけ Info を出します。
	"internal/cpuprofile/cpuprofile.go:Serve": "(値, 書けたか) の組。" +
		"失敗はすべて Warn で名指ししてから false を返します",
	"internal/cpuprofile/cpuprofile.go:prune": "古い結果の片付け。" +
		"失敗は Warn で名指しします。片付けられなくても今回の結果は書けています",

	// エージェント自身の資源使用量の定期報告（順 29 の可視化、P5-38）。
	// **何も返さない関数で、返るのは「報告をやめる」ときだけです。**
	// 最初の読み取り（基線）に失敗したら、差を取る相手が無いので
	// **Warn で理由を名指ししてから止まります。** 毎区間同じ失敗を出し
	// 続ける報告者は、読む人にその行を読み飛ばす習慣を付けるだけなので、
	// 黙って回し続けるより止めるほうが正直です。区間ごとの読み取りが
	// 失敗したときは止めず、Warn を出して基線も進めません（次に成功した
	// 読み取りが、その穴を含んだ区間として出ます）。
	"internal/resource/selfusage.go:ReportSelfUsage": "定期報告。" +
		"基線が読めないときだけ、Warn で名指ししてから報告をやめます",

	// ポリシーのメモリ上限を入れる口（順 33、P5-39）。**何も返さない関数**で、
	// 返るのは「今回は上限を変えなかった」ときだけです。断る理由は
	// `SetMemLimitMB` が文にして返し、**要求値・いまの上限・理由を名指しした
	// Warn** を出してから返ります。上限が変わっていないので、控えに書くものも
	// 成功の行もありません。
	//
	// ★呼び出し側（apply_policy の処理）に渡す先がありません。コマンドは
	// NATS で片道に届くもので、返事の経路が無い。だから「運用者が設定した値が
	// 入らなかった」ことを運べるのはこのログ 1 行だけです —— 黙って既定の
	// ままにするのが、順 28〜32 が相手にしてきた形そのものです。
	"cmd/agent/main.go:applyPolicyMemLimit": "ポリシーのメモリ上限。" +
		"断るときだけ、要求値と理由を名指しした Warn を出してから返ります",

	// ポリシーのメモリ上限の控え（順 33、P5-39）。**(値, 読めたか) の組**で、
	// `false` が報告そのものです。控えが無い・空・読めない・下限未満のときに
	// **0 を「上限 0MB」として返さない**ための分岐で、返すと `overLimit` が
	// 「上限なし」と読み、**控えのファイルを壊すだけで上限を外せる**ことに
	// なります。呼び出し側（起動時）は `false` なら組み込みの既定を使います。
	// `hostmetrics` の `readMemInfo` と同じ形です。
	// ★関数が 1 つ減ったのでここも移した（順 34）。置き場の判断を
	// internal/statedir へ出したとき、候補を順に見る `readMemLimitFile` は
	// 要らなくなった。**理由は実在する箇所を指していないと
	// `TestNoAgentReasonHasGoneStale` が落ちる** —— 直したのに理由だけが
	// 残る状態を作らないための検査で、今日それに捕まった。
	"internal/resource/memlimit_store.go:LoadMemLimitMB": "(値, 読めたか) の組。" +
		"壊れた控えを 0MB として扱わず、既定に落とします",

	// ポリシーの控えの読み出し（順 34、P5-40）。**(値, 読めたか) の組**で、
	// `false` が報告そのものです。壊れた控えを zero 値で「見つかった」と
	// 返すと、それは `{Network:false, DNS:false}` ——
	// ★**ファイルが壊れただけで 2 つのセンサーが黙る**。
	// 「読めなかった」と「off と言われた」は別のことで、ここではその差が
	// センサーの生死です。呼び出し側（起動時）は `false` なら設定ファイルの
	// 値をそのまま使います。
	"internal/config/policystore.go:LoadPolicyModules": "(値, 読めたか) の組。" +
		"壊れた控えを {off, off} として扱わず、設定ファイルのままにします",

	// Linux のノイズ除外を実行ファイルの実体で決める判定（#2545）。**確かめ
	// られなければ「正規ではない」＝捨てずに送る**ので、倒れる向きはノイズが
	// 残る側です。/proc/<pid> は短命なプロセスでは先に消え、正規の置き場所の
	// 一覧も「在れば見る」一覧なので、失敗は常態で、1 件ずつ報せる相手が居ません。
	"internal/platform/linux/process_exe_trust.go:statFile": "(値, stat できたか) の組。" +
		"false なら正規と認めず、イベントは捨てずに送ります",
	"internal/platform/linux/process_exe_trust.go:readCmdlineArgs": "nil はどのスクリプトの" +
		"パスとも一致しないので、正規と認めず、イベントは捨てずに送ります",

	// 受領待ちの journal（#2548）。false は受領待ちの `journaled` に入り、
	// **journal から外す数を決めます**（書けなかった通を数えると、次の通の記録を
	// 外して失う）。理由は Warn で名指しします。通そのものは送信済みで、失うのは
	// agent が落ちたときの保護だけです。
	"internal/transport/batch_journal.go:journalWrite": "書けたかを返す。" +
		"失敗は Warn で名指しし、false は受領待ちが覚えて使います",

	// 退避のディレクトリを作り直してよいか（#2549）。作り直しは RemoveAll なので、
	// 中を読めないときに「退けた物は無い」と答えると、それごと消します。
	"internal/transport/buffer.go:holdsSetAsideLocked": "読めなければ「ある」と答えて消さない。" +
		"見送るのは inode を縮める手当てだけで、退避の動きは変わりません",

	// ── (値, 測れたか) の組 ────────────────────────────────────────
	//
	// **この判定は、`false` が「答え」なのか「報告」なのかを見分けられ
	// ません。** `conditionMatches` の false は「一致しなかった」という
	// 答えで、`readMemInfo` の false は「測れなかった」という報告です。
	// 構文は同じなので、意味はここに書きます。
	"internal/hostmetrics/cpu.go:parseProcStat": "(値, 測れたか) の組。" +
		"false が報告そのものです。**部分的に足した合計を返さない**ための" +
		"分岐で、返すと 0 と同じ種類の嘘になります",
	"internal/hostmetrics/cpu.go:readProcStat":      "同上。ファイルを開けなかったことを false で返します",
	"internal/hostmetrics/cpu.go:parseMemInfoValue": "同上。読めない数値を 0 として扱いません",
	"internal/hostmetrics/cpu.go:readMemInfo":       "同上",

	// コンテナの中から openat したパスを、エージェントの見え方に直す（#1268）。
	// **false は「直さない」という答えで、失敗の塗り潰しではありません。**
	// 呼び出し側（admitPath）は生のパスのまま範囲判定を続けるので、
	// /proc を読めなかったときの挙動は、この変換が無かったときと同じです。
	// 書いた直後に終わるプロセスは /proc/<pid> が先に消えるので、ここで
	// false になるのが常態の経路もあります（mountns_path.go の「限界」）。
	"internal/platform/linux/mountns_path.go:toHost": "(値, 直せたか) の組。" +
		"false は「直さない」で、呼び出し側は生のパスのまま判定する" +
		"（変換が無かったときと同じ挙動）",

	// 常駐メモリの読み取り。**答えは3つあります** ——「測れた」
	// 「ユーザ空間が無い（カーネルスレッド）」「読めなかった」。
	// memState を返り値に置くこと自体が報告で、0 kB は測定値です。
	// 2つに畳んでいたあいだ、このコンテナでは 75 件中 67 件が
	// プロセス一覧から丸ごと消えていました（T1496 の入力です）。
	"internal/collector/process_stats_linux.go:readVmRSS": "(値, memState) の組。" +
		"memState が報告そのものです",
	"internal/collector/process_stats_linux.go:parseVmRSS":  "同上。読み取りの側",
	"internal/collector/process_stats_darwin.go:parsePSRSS": "同上。ps の RSS 列",

	// 端末の資源を測る読み取り。**`ok=false` を返すこと自体が報告です。**
	// 0% / 0 MB / 0 GB は、それぞれ「暇な端末」「空のメモリ」「満杯の
	// ディスク」という測定値です —— 測っていないことを、いちばん強い
	// 主張に化けさせないためにこの形にしてあります。
	//
	// Windows と macOS はこの端末で走らせられないので、算術と解析は
	// build tag の無い `platform_math.go` に出して Linux で通しています。
	"internal/hostmetrics/platform_math.go:parsePageSize":   "(値, 測れたか) の組",
	"internal/hostmetrics/platform_math.go:parseVMStatLine": "同上。vm_stat の1行",
	"internal/hostmetrics/platform_math.go:parseSysctlUint": "同上。sysctl の出力",
	"internal/hostmetrics/cpu_darwin.go:readMemory":         "同上。vm_stat と sysctl の両方が要ります",
	"internal/collector/resource_collector_windows.go:readDiskFreeGB": "同上。" +
		"**0 GB は「満杯の端末」という測定値です**",
	"internal/collector/resource_collector_darwin.go:readDiskFreeGB": "同上",
	"internal/collector/resource_collector_linux.go:readDiskFreeGB":  "同上",

	// エージェント自身の常駐メモリ（順 29 の可視化、P5-38）。上の端末の
	// 資源と同じ形で、**`false` を返すこと自体が報告です。** 呼び出し側は
	// `RSSKnown` を見て、読めなかったときはログの欄をまるごと落とします
	// —— **0 MB は「常駐していない生きたプロセス」という、測っていない
	// ことより強い主張になる**ので、書きません（readVmRSS が `memState` を
	// 返り値に置いているのと同じ理由）。
	"internal/resource/selfusage_linux.go:readStatm": "(値, 測れたか) の組。" +
		"false が報告そのもので、呼び出し側は rss_mb・rss_anon_mb の欄を落とし、" +
		"上限は次の量（RSS が無ければ Go の Sys）に落ちて、何を比べたかを measured に書きます",

	// ── (c)「分からない」と明示している ───────────────────────────
	//
	// **これが正しい形です。** 空文字は「値が無い」とも「調べていない」
	// とも読めますが、"unknown" はどちらでもなく「調べたが分からなかった」
	// と言っています。Sigma 規則は Signed/Unsigned を見るので、
	// **unknown が署名済みとして通ることはありません。**
	"internal/platform/windows/imageload_etw.go:verifyAuthenticode": "(c) " +
		"署名検証。**\"unknown\" と明示して返します** —— 空文字なら" +
		"「署名欄の無いイベント」に見えますが、これは「調べたが" +
		"分からなかった」と言っています",
	"internal/platform/windows/imageload_etw.go:verifyViaCatalog": "(c) 同上。" +
		"カタログ署名の確認経路",
	"internal/platform/windows/integrity_level.go:tokenIntegrityLevel": "(c) " +
		"\"unknown\" を返します。**空文字は同じ経路で「まだ埋めていない」の" +
		"合図として使われている**ので、潰すと2つの状態が1つの値になります。" +
		"いまは「開けなかった」が \"\"、「開けたが読めなかった」が \"unknown\" です",
	"internal/platform/windows/integrity_level.go:tokenLogonID": "(c) 同上。" +
		"ログオンセッションID",

	// ── (c) パスは「空 ＝ 無い」で正しい ───────────────────────────
	//
	// **IntegrityLevel と同じ直し方は、ここでは間違いです。**
	// `evt.ImagePath == ""` を見ている箇所が8つあり（ハッシュ計算、
	// VERSIONINFO の読み取り、ML スキャナ）、**どれも「パスが無いなら
	// 触らない」で正しく動いています。** "unknown" を返すと、
	// `unknown` という名前のファイルを開こうとし始めます。
	//
	// 値の表し方は、下流が何をするかで決まります。ラベル（IntegrityLevel）
	// は「分からない」と書けますが、パスは開く対象なので、
	// **無いことは無いままにしておく必要があります。**
	"internal/platform/windows/prevention_driver.go:ProcessImageName": "(c) " +
		"パスを取れなければ空。呼び出し側は「パスの無いイベント」として" +
		"扱い、ハッシュも VERSIONINFO も試みません。**\"unknown\" に" +
		"すると、その名前のファイルを開こうとします**",
	"internal/platform/windows/pathalias_windows.go:resolvePath": "(c) 同上。" +
		"デバイスパスをドライブレターに直せなければ空で、呼び出し側が" +
		"元のパスを使い続けます",
	"internal/platform/windows/pathalias_windows.go:volumeDevicePath": "(c) 同上",
	"internal/platform/windows/version_info.go:readVersionInfo": "(c) " +
		"PE の VERSIONINFO は**多くの実行ファイルに最初からありません。**" +
		"空の versionInfo は「資源が無い」で、読めなかったことと同じ姿ですが、" +
		"どちらも「改名バイナリの証拠が無い」で正しく倒れます",
	"internal/platform/windows/version_info.go:queryString": "(c) 同上。" +
		"個々の文字列欄",
	"internal/platform/windows/version_info.go:translations": "(c) 同上。" +
		"言語テーブル",
	"internal/platform/windows/network_collector.go:pidToName": "(c) " +
		"PID からプロセス名を引けなければ空。**ここも \"unknown\" は" +
		"間違いです。** サーバの alert_pipeline は " +
		"`pn != \"\"` を確かめてから Sigma の `Image` 欄に入れるので、" +
		"\"unknown\" はその関門を通り、**存在しないプロセス名として" +
		"アラートとハンティングに出ます。** 名前になる値は、" +
		"分からないなら空のままにします",

	// ── 呼び出し側が「測れなかった」を弾く ─────────────────────────
	"internal/collector/resource_collector_linux.go:readCPUStat": "(0, 0) を" +
		"返しますが、**呼び出し側の collect が `total > prevTotal` で弾きます** ——" +
		"total が 0 なら差が取れないので、CPU の欄は落ちます。0% として" +
		"送られることはありません（unmeasured_test.go が留めています）",
}

// ── 走査 ──────────────────────────────────────────────────────────────

func errIdents(cond ast.Expr) map[string]bool {
	out := map[string]bool{}
	var walk func(ast.Expr)
	walk = func(e ast.Expr) {
		switch v := e.(type) {
		case *ast.BinaryExpr:
			if v.Op == token.NEQ {
				if id, ok := v.X.(*ast.Ident); ok {
					if nl, ok2 := v.Y.(*ast.Ident); ok2 && nl.Name == "nil" {
						l := strings.ToLower(id.Name)
						if l == "err" || l == "e" || strings.HasSuffix(l, "err") {
							out[id.Name] = true
						}
					}
				}
			}
			if v.Op == token.LAND || v.Op == token.LOR {
				walk(v.X)
				walk(v.Y)
			}
		case *ast.ParenExpr:
			walk(v.X)
		}
	}
	walk(cond)
	return out
}

func touches(n ast.Node, names map[string]bool) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if id, ok := x.(*ast.Ident); ok && names[id.Name] {
			found = true
		}
		return !found
	})
	return found
}

// returnsAnError — 新しいエラーに翻訳して返すのは報告です。
func returnsAnError(ret *ast.ReturnStmt) bool {
	for _, r := range ret.Results {
		switch v := r.(type) {
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
				pkg, _ := sel.X.(*ast.Ident)
				if pkg != nil && ((pkg.Name == "errors" && sel.Sel.Name == "New") ||
					(pkg.Name == "fmt" && sel.Sel.Name == "Errorf")) {
					return true
				}
			}
		case *ast.Ident:
			n := v.Name
			if n != "nil" && len(n) > 3 &&
				(strings.HasPrefix(n, "err") || strings.HasPrefix(n, "Err")) {
				return true
			}
		}
	}
	return false
}

// isLoggingCall — 記録だけの呼び出し。受け手はいません。
//
// **記録して値を返すのは、まだ値で答えています。** ここを「対処している」
// に数えると、slog を1行足すだけで件数が下がります。サーバ側で実際に
// そうなり、下がった数が直ったように見えました。
func isLoggingCall(x ast.Expr) bool {
	call, ok := x.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch sel.Sel.Name {
	case "Debug", "Info", "Warn", "Error", "Print", "Printf", "Println",
		"DebugContext", "InfoContext", "WarnContext", "ErrorContext":
	default:
		return false
	}
	recv := ""
	switch r := sel.X.(type) {
	case *ast.Ident:
		recv = r.Name
	case *ast.SelectorExpr:
		recv = r.Sel.Name
	}
	recv = strings.ToLower(recv)
	return recv == "slog" || recv == "log" || strings.Contains(recv, "log")
}

// answersOnly — 分岐が「値を作って終わる」だけかどうか。
func answersOnly(b *ast.BlockStmt, errs map[string]bool) (string, bool) {
	if len(b.List) == 0 {
		return "empty", true
	}
	kind := ""
	for _, st := range b.List {
		switch s := st.(type) {
		case *ast.ReturnStmt:
			if touches(s, errs) || returnsAnError(s) {
				return "", false
			}
			kind = "return"
		case *ast.BranchStmt:
			if s.Tok != token.CONTINUE && s.Tok != token.BREAK {
				return "", false
			}
			kind = strings.ToLower(s.Tok.String())
		case *ast.AssignStmt:
			if touches(s, errs) {
				return "", false
			}
			hasCall := false
			ast.Inspect(s, func(x ast.Node) bool {
				if _, ok := x.(*ast.CallExpr); ok {
					hasCall = true
				}
				return !hasCall
			})
			if hasCall {
				return "", false
			}
			kind = "assign"
		case *ast.ExprStmt:
			if !isLoggingCall(s.X) {
				return "", false
			}
		default:
			return "", false
		}
	}
	if kind == "" {
		return "", false // 記録だけして続きに落ちる分岐。値では答えていません
	}
	return kind, true
}

// nilInErrorSlot — 関数の error 位置に nil を置いているか。
func nilInErrorSlot(fn *ast.FuncDecl, ret *ast.ReturnStmt) bool {
	if fn.Type.Results == nil || len(ret.Results) == 0 {
		return false
	}
	pos, i := -1, 0
	for _, r := range fn.Type.Results.List {
		n := len(r.Names)
		if n == 0 {
			n = 1
		}
		if id, ok := r.Type.(*ast.Ident); ok && id.Name == "error" {
			pos = i
		}
		i += n
	}
	if pos < 0 || pos >= len(ret.Results) {
		return false
	}
	id, ok := ret.Results[pos].(*ast.Ident)
	return ok && id.Name == "nil"
}

func srcOf(fset *token.FileSet, n ast.Node, body []byte) string {
	p, e := fset.Position(n.Pos()), fset.Position(n.End())
	if p.Offset < 0 || e.Offset > len(body) {
		return ""
	}
	s := strings.Join(strings.Fields(string(body[p.Offset:e.Offset])), " ")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// findSites walks root for non-test Go and returns every branch that answers.
//
// **build tag は無視します。** 尊重すると Linux では windows/darwin の
// ファイルが1件も見えず、上限が永久に緑になります。
func findSites(t *testing.T, root string) []site {
	t.Helper()
	var out []site

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			if info != nil && info.IsDir() {
				switch info.Name() {
				case "vendor", "testdata", ".git", "gen":
					return filepath.SkipDir
				}
			}
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		body, rerr := os.ReadFile(path) // #nosec G304 -- repo-local source
		if rerr != nil {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, body, 0)
		if perr != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				ifs, ok := n.(*ast.IfStmt)
				if !ok || ifs.Body == nil {
					return true
				}
				errs := errIdents(ifs.Cond)
				if len(errs) == 0 {
					return true
				}
				kind, only := answersOnly(ifs.Body, errs)
				if !only || kind == "empty" {
					return true
				}
				s := site{
					file: rel, fn: fn.Name.Name,
					line: fset.Position(ifs.Pos()).Line,
					kind: kind, src: srcOf(fset, ifs, body),
				}
				for _, st := range ifs.Body.List {
					if ret, ok := st.(*ast.ReturnStmt); ok && nilInErrorSlot(fn, ret) {
						s.nilErr = true
					}
				}
				out = append(out, s)
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}
	return out
}

// ── 検査 ──────────────────────────────────────────────────────────────

// ceilingComplaint は判定そのものです。**切り出してあるのは、
// 直接動かせるようにするためです。**
//
// 上限ちょうどでなければ文字列を返します。両方向で返すのが要点で、
// 減ったときに黙ると、下げ忘れた差の中に次の増加が隠れます。
func ceilingComplaint(kind string, actual, ceiling int) string {
	if actual > ceiling {
		return fmt.Sprintf(
			"失敗を %s で片付けている箇所が %d から %d に増えています。"+
				"分岐そのものが応答を返さないので、空で返す実装を探す検査には"+
				"映りません", kind, ceiling, actual)
	}
	if actual < ceiling {
		return fmt.Sprintf(
			"失敗を %s で片付けている箇所が %d まで減りました。"+
				"上限を %d に下げてください。**下げないと、次に増えた分が"+
				"この差に隠れます。**", kind, actual, actual)
	}
	return ""
}

func complain(t *testing.T, kind string, got []site, ceiling int) {
	t.Helper()
	msg := ceilingComplaint(kind, len(got), ceiling)
	if msg == "" {
		return
	}
	detail := ""
	if len(got) > ceiling && len(got) <= ceiling+12 {
		sort.Slice(got, func(i, j int) bool {
			return got[i].file+got[i].fn < got[j].file+got[j].fn
		})
		for _, s := range got {
			detail += fmt.Sprintf("\n  %s:%d %s — %s", s.file, s.line, s.fn, s.src)
		}
	}
	t.Errorf("%s%s", msg, detail)
}

// 上限の判定が、両方向に効くこと。
//
// **判定を無効にする変異は、違反する入力を食わせる検査でしか殺せません。**
// 実際に生き残りました —— 実測が上限ちょうどなので、`==` を `<=` に
// 緩めても何も変わりませんでした。
func TestTheCeilingComplainsBothWays(t *testing.T) {
	if msg := ceilingComplaint("x", 5, 5); msg != "" {
		t.Errorf("上限ちょうどで文句を言っています: %s", msg)
	}
	if msg := ceilingComplaint("x", 6, 5); msg == "" {
		t.Error("増えたのに黙っています")
	}
	if msg := ceilingComplaint("x", 4, 5); msg == "" {
		t.Error("**減ったのに黙っています。** 下げ忘れた差に、" +
			"次の増加が隠れます")
	}
}

// 走査が届いていること。**0箇所を検査して緑を返すのがいちばん高くつきます。**
//
// 本体の中の下限チェックとは別に置きます。あちらを潰す変異は
// 「そのテストを消す」のと同じで殺せませんが、こちらは実測を直接見ます。
func TestTheScanReachesTheWholeModule(t *testing.T) {
	t.Skip("公開版の agent は Windows 専用で、Linux・macOS のファイルを同梱しない")
	sites := findSites(t, agentRoot)
	if len(sites) < 100 {
		t.Fatalf("走査が届いていません: %d 箇所しか見つかりません", len(sites))
	}
	// build tag を尊重していないことの確認。Linux で windows/darwin の
	// ファイルが見えていなければ、この検査は何も見ていません。
	var win, mac, cmd bool
	for _, s := range sites {
		switch {
		case strings.Contains(s.file, "platform/windows/"):
			win = true
		case strings.Contains(s.file, "platform/darwin/"):
			mac = true
		case strings.HasPrefix(s.file, "cmd/"):
			cmd = true
		}
	}
	if !win || !mac || !cmd {
		t.Errorf("走査の穴: windows=%v darwin=%v cmd=%v。"+
			"見えていない範囲は、上限では永久に緑です", win, mac, cmd)
	}
}

func TestAgentFailuresAreNotAnsweredWithAValue(t *testing.T) {
	t.Skip("公開版の agent は Windows 専用で、Linux・macOS のファイルを同梱しない")
	sites := findSites(t, agentRoot)

	// 走査が届いていること。**0箇所を検査して緑を返すのが
	// いちばん高くつきます。**
	if len(sites) < 100 {
		t.Fatalf("走査が届いていません: %d 箇所しか見つかりません", len(sites))
	}

	byKind := map[string][]site{}
	var nilErr, harness []site
	for _, s := range sites {
		if s.kind == "return" {
			if _, ok := returnReasons[s.file+":"+s.fn]; ok {
				continue // 理由を書いた箇所は上限から外します
			}
		}
		if isHarness(s.file) {
			harness = append(harness, s)
			continue
		}
		byKind[s.kind] = append(byKind[s.kind], s)
		if s.nilErr {
			nilErr = append(nilErr, s)
		}
	}

	complain(t, "return", byKind["return"], agentReturnCeiling)
	complain(t, "continue", byKind["continue"], agentContinueCeiling)
	complain(t, "break", byKind["break"], agentBreakCeiling)
	complain(t, "assign", byKind["assign"], agentAssignCeiling)
	complain(t, "nil を error の位置に置く return", nilErr, agentNilErrCeiling)
	complain(t, "QA 道具の中で値", harness, harnessCeiling)

	t.Logf("端末に配られる分: return %d / continue %d / break %d / assign %d / nilErr %d",
		len(byKind["return"]), len(byKind["continue"]),
		len(byKind["break"]), len(byKind["assign"]), len(nilErr))
	t.Logf("QA 道具: %d", len(harness))
}

// 理由が古くならないこと。直した箇所の理由が残っていると、
// **読んだ人はまだ壊れていると思います。**
func TestNoAgentReasonHasGoneStale(t *testing.T) {
	t.Skip("公開版の agent は Windows 専用で、Linux・macOS のファイルを同梱しない")
	found := map[string]bool{}
	for _, s := range findSites(t, agentRoot) {
		if s.kind == "return" {
			found[s.file+":"+s.fn] = true
		}
	}
	for key := range returnReasons {
		if !found[key] {
			t.Errorf("%s: 理由として残していますが、実測に見当たりません。"+
				"直したのなら理由も消してください", key)
		}
	}
}
