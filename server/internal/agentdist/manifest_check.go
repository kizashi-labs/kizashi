package agentdist

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/updater"
)

// ManifestState は配布ディレクトリの署名状態を表します。
type ManifestState struct {
	ManifestPresent  bool
	SignaturePresent bool
	// SignatureValid は、置いてある署名が**その release.json に対する**もので
	// あるときだけ true です。存在の有無（SignaturePresent）とは別物 ——
	// 版を上げて release.json を作り直し、署名だけ前の版のまま残す、が
	// 実際に起きます（2026-09-16）。
	SignatureValid bool
	// SignatureError は署名を照合できなかった理由です。運用者向けの文言。
	SignatureError  string
	ManifestVersion string
	Advertised      string
	// Mismatched は、マニフェストが約束した SHA-256 と実体が食い違う配布物です。
	Mismatched []string
	// Missing は、マニフェストに載っているのに置かれていない配布物です。
	Missing []string
	// Artifacts はマニフェストに載っている配布物の件数です。
	Artifacts int

	// Staged は、署名を待っている（または署名済みで api の再起動を待っている）
	// イメージの配布物です。無ければ nil。
	//
	// **Deliverable() には効きません。** 署名待ちのあいだも端末は署名済みの版を
	// 受け取れるので、「配れない」ではありません。ただし放置すると、作り直した
	// 中身はいつまでも端末に届きません —— それを見えるようにするための項目です
	// （Place / StagedDirName）。
	Staged *StagedState

	// Variants は、**変種を名乗る配布物が本当にその変種の中身を持っているか**です
	// （variant_content.go）。
	//
	// **Deliverable() には効きません**（Staged と同じ）。強制版が載っていない
	// ことを「配れない」にすると全端末の更新が止まるので、観測のみの agent を
	// 配っている方がまだ軽い、という判断です。ただし放置すると、その変種を
	// 要求する端末は**名前どおりの防御を得られないまま**動きます ——
	// それを見えるようにするための項目です。
	//
	// 実測 (2026-10-28): `edr-agent-linux-amd64-ebpf` が 2 か月、通常版と
	// バイト単位で同一のまま配られていました。整合は取れていたので
	// deliverable は 1、fault は全 0 でした。
	Variants []VariantContent

	// DowngradeAllowedUntil は、このマニフェストが**版の降格を許可**している場合の
	// 失効時刻です。端末は既定で降格を拒みますが（台帳 P1-9 残1）、ロールバック用に
	// 期限付きで開けられます。**窓が開いている間は、その版までの巻き戻しが通ります** ——
	// 開けたまま忘れるのがいちばん悪いので、配れているかと同じ場所に出します。
	DowngradeAllowedUntil *time.Time

	// SignedBy / SignedAt は、この一覧に誰がいつ署名したかです。**署名対象なので
	// 改竄できません**（別ファイルに書くだけだと署名と記録が別物になり、片方だけ
	// 偽れます）。空なら、署名者を記録しない古い手順で署名されたものです。
	SignedBy string
	SignedAt *time.Time

	// ContentHashes は**いま配布ディレクトリに置かれている実体**のハッシュです
	// （ファイル名 → ディスクから読んだ sha256）。マニフェストが約束した値では
	// ありません。読めなかったファイルは載りません。マニフェストが読めない
	// ときは nil です。
	//
	// ★**マニフェスト側を見ても気づけません。** 2026-09-24 に実際に起きた形は、
	// バイナリを差し替えたうえで release.json も作り直し、**版を 1.4.14 のまま
	// 据え置いた**ものでした。マニフェストと実体は一致し、署名も有効で、
	// 既存の検査はすべて健全と答えます。気づけたのは、ファイル単位の mtime と
	// sha256 を手で突き合わせたときだけでした。
	//
	// 版が同じまま中身が変わったことは、**前回観測した値と比べる以外に
	// 知る方法がありません**（contentWatch）。1 本の指紋に束ねないのは、
	// 一覧にファイルを足しただけで「変わった」になるのを避け、どれが
	// 入れ替わったかを言えるようにするためです。
	ContentHashes map[string]string
	// ContentHashesComplete は、ContentHashes が**配布物を数え切った結果**かどうかです。
	//
	// release.json が無い・読めない・壊れている周期は、配布物の一覧そのものが
	// 手に入らないので、ContentHashes は nil です。これを「全部無くなった」と
	// 比べると、全件が消失として残り、**次の周期に全件が初回観測になります**
	// —— その間に本物の差し替えがあっても、旧値が消えているので遷移として
	// 数えられません。読めなかった配布物（ENOENT 以外の失敗）があるときも同じです。
	//
	// false の周期は比較に使いません（ContentTracker.ApplyState）。
	ContentHashesComplete bool

	// ReadError is set when the manifest exists-or-not could not even be
	// determined (permission, I/O). ENOENT のときは空 —— 「無い」はこの機能の
	// 主目的（署名忘れの可視化）そのもので、失敗ではない。
	ReadError string
}

// Deliverable は「この状態でエージェントが更新を受け取れるか」を返します。
//
// ★**`ReadError` を足しました（2026-09-24）。** 見ていなかったので、
// 「読めなかったが他の項目は揃っている」状態が **`Deliverable() = true` なのに
// `Cause() = read_error`** という矛盾を作れました。
//
// いまの `CheckManifest` は読み込みに失敗すると `ManifestPresent = false` の
// まま早期 return するので、**この状態は実際には起きません。振る舞いは
// 変わりません。** それでも足すのは、`edr_agent_manifest_fault` を出すように
// した以上、「原因がある」と「配れない」が一致していないと**指標が矛盾する**
// ためです（`fault{cause="read_error"} = 1` と `deliverable = 1` が同時に立つ）。
//
// この不変条件は TestCauseAndDeliverableAgree が留めます。
// 見つけたのはその検査自身で、書いた直後に基準が赤になりました。
func (s ManifestState) Deliverable() bool {
	return s.ReadError == "" &&
		s.ManifestPresent && s.SignaturePresent && s.SignatureValid &&
		s.Advertised != "" && s.ManifestVersion == s.Advertised &&
		len(s.Mismatched) == 0 && len(s.Missing) == 0
}

// 配れない原因を表す短い語。**指標のラベルに載せるので、値は有限で固定**です。
//
// 理由の文（Reason）はファイル名や版を含むので、そのままラベルにすると系列が
// 際限なく増えます。ラベルには語だけを載せ、詳しい文はログと画面に出します。
const (
	FaultNone                = ""
	FaultReadError           = "read_error"
	FaultManifestMissing     = "manifest_missing"
	FaultSignatureMissing    = "signature_missing"
	FaultSignatureInvalid    = "signature_invalid"
	FaultAdvertisedEmpty     = "advertised_empty"
	FaultVersionMismatch     = "version_mismatch"
	FaultArtifactsMissing    = "artifacts_missing"
	FaultArtifactsMismatched = "artifacts_mismatched"
)

// AllFaultCauses は指標に出す原因の全部です。**毎回すべてを書き出します** ——
// 該当するものを 1、残りを 0 に。書かないと、原因が変わったときに前の系列が
// 1 のまま残り、**直したはずの原因が鳴り続けます**。
var AllFaultCauses = []string{
	FaultReadError,
	FaultManifestMissing,
	FaultSignatureMissing,
	FaultSignatureInvalid,
	FaultAdvertisedEmpty,
	FaultVersionMismatch,
	FaultArtifactsMissing,
	FaultArtifactsMismatched,
}

// Cause は配れない原因を短い語で返します。配れるときは空文字。
func (s ManifestState) Cause() string { c, _ := s.fault(); return c }

// Reason は配れない理由を、運用者がそのまま動ける言葉で返します。
func (s ManifestState) Reason() string { _, r := s.fault(); return r }

// fault は原因の語と理由の文を**同じ 1 つの switch から**返します。
//
// ★**分けて書きません。** 同じ事実を 2 か所で判定すると片方だけが古くなる ——
// この repo が繰り返し踏んでいる形です。実際 2026-09-23 に、
// `EDRAgentUpdatesNotDeliverable` の説明文が原因を 1 つしか名指しできず、
// 署名が無効なときに「食い違う配布物が 0 件あります」と出て、**何も壊れて
// いないように読めました**（0 件は事実で、原因が別だった）。理由の文は
// 最初からここにあったのに、**指標に出ていないのでアラートが使えなかった**
// だけです。
func (s ManifestState) fault() (cause, reason string) {
	switch {
	case s.ReadError != "":
		// 「読めなかった」を「無い」と言わない —— 権限や I/O の失敗を
		// 「未生成」と案内すると、運用者は releasegen を回して直らない。
		return FaultReadError, "release.json を確認できません: " + s.ReadError
	case !s.ManifestPresent:
		return FaultManifestMissing, "release.json がありません（releasegen で生成してください）"
	case !s.SignaturePresent:
		return FaultSignatureMissing, "release.json.sig がありません（鍵のある機械で releasegen --sign）"
	case !s.SignatureValid:
		// **「ある」と「効く」は別。** 版を上げて release.json を作り直すと、
		// 前の版の署名がそのまま残る。ファイルの有無しか見ないと、この状態を
		// 「揃っている」と報告してしまう。
		return FaultSignatureInvalid,
			"release.json.sig が release.json と対応していません（鍵のある機械で releasegen --sign し直してください）: " +
				s.SignatureError
	case s.Advertised == "":
		return FaultAdvertisedEmpty, "提示する版が空です（VERSION を刻んでビルドするか AGENT_LATEST_VERSION を設定）"
	case s.ManifestVersion != s.Advertised:
		return FaultVersionMismatch, fmt.Sprintf("提示する版 %s に対しマニフェストは %s です（署名し直してください）",
			s.Advertised, s.ManifestVersion)
	case len(s.Missing) > 0:
		return FaultArtifactsMissing, fmt.Sprintf("マニフェストに載っている配布物がありません: %s", strings.Join(s.Missing, ", "))
	case len(s.Mismatched) > 0:
		return FaultArtifactsMismatched, fmt.Sprintf("配布物がマニフェストの SHA-256 と一致しません: %s（署名し直してください）",
			strings.Join(s.Mismatched, ", "))
	}
	return FaultNone, ""
}

// manifestVerify is license.VerifyDetached, indirected so tests can run the same
// verification against a throwaway key. **鍵を差し替える API を本番側に生やさない**
// ための形で、internal/updater の bundleVerify と揃えてあります。
var manifestVerify = license.VerifyDetached

// CheckManifest inspects the served directory and reports whether agents can
// actually take an update.
//
// **「署名していないので配れない」は、これまで端末側のログにしか出ませんでした。**
// サーバの運用者からは何も見えず、版だけ上げて配布物を差し替えた状態 ——
// エージェントが一台も更新できない状態 —— が、外形上は正常に見えます。
//
// エージェント側の拒否理由（実測 2026-08-31）:
//
//	[updater] アップデートの適用に失敗しました
//	  error="更新を中止しました（真正性を確認できません）:
//	         リリースマニフェストを取得できません: サーバが 404 を返しました"
//
// 署名は CI では付けられません（秘密鍵を CI に置くと、ビルド環境の侵害が
// そのまま正規署名の偽造になり、この仕組みの意味が消えます）。リリースが
// 「CI が置く」→「担当者が署名する」の 2 段になる以上、**2 段目を忘れた状態が
// 見えることが要ります。**
func CheckManifest(binDir, advertisedVersion string) ManifestState {
	st := checkDir(binDir, advertisedVersion)
	// 配布中の版を渡すのは、**版を上げていない置き場**を署名待ちと区別するため
	// （checkStaged / StagedVersionNotRaised）。
	// 署名が合わない一覧の版は「配布中の版」と言えないので渡しません。
	served := ""
	if st.SignatureValid {
		served = st.ManifestVersion
	}
	st.Staged = checkStaged(binDir, served)
	// **変種の中身もここで見ます。** 判定を Observe 側に置くと、画面
	// （agent_distribution_handler）と指標で別の事実を見ることになります。
	// 読むのは buildinfo だけ（高々 3 ファイル）で、この関数が既にやっている
	// 配布物全件の SHA-256 の脇では無視できる重さです。
	st.Variants = CheckVariants(binDir)
	return st
}

// checkDir は 1 つのディレクトリの署名と配布物を照合します。CheckManifest の
// 本体で、署名待ちの置き場（StagedDirName）の照合にも同じものを使います ——
// **「署名済みか」の判定を 2 つ作らない**ためです。
func checkDir(binDir, advertisedVersion string) ManifestState {
	st := ManifestState{Advertised: advertisedVersion}

	raw, err := os.ReadFile(filepath.Join(binDir, updater.ReleaseManifestName))
	if err != nil {
		if !os.IsNotExist(err) {
			st.ReadError = err.Error()
		}
		return st
	}
	st.ManifestPresent = true

	// **署名は「ある」だけでなく「その release.json に対応している」ことを見ます。**
	//
	// ここでの検証は真正性の保証ではありません —— サーバを信じない設計なので、
	// サーバが「検証しました」と言っても端末には何の意味もありません。見るのは
	// **運用の取りこぼし**です。版を上げて release.json を作り直し、署名だけ
	// 前の版のまま残す、が実際に起きます。
	//
	// 2026-09-16 の実測: 版を 1.4.13 → 1.4.14 に上げて配布物 26 件が入れ替わり、
	// release.json も作り直されたのに、署名は前日のまま残っていた。存在しか
	// 見ていなかったこの検査は **「エージェントの配布が復旧しました」と報告した**。
	// 端末側の検証は落ち続けており、更新は 1 台も届いていない。しかも Watch は
	// 状態が変わったときだけ書くので、**偽の復旧だけがログに残り、本物の復旧は
	// 無言**になる。運用者は直った時刻すら読み違える。
	//
	// 鍵はライセンス検証と同じベンダ鍵（license.VerifyDetached）。ここで鍵を
	// 別に持つと 3 本目になり、食い違ったときに気づけない。
	// #nosec G304 -- binDir は起動時に決まる配布ディレクトリ、ファイル名は定数。利用者入力ではありません（85 行目の release.json と同じ）。
	sigRaw, sigErr := os.ReadFile(filepath.Join(binDir, updater.ReleaseManifestSigName))
	if sigErr == nil {
		st.SignaturePresent = true
		if err := manifestVerify(raw, strings.TrimSpace(string(sigRaw))); err != nil {
			st.SignatureError = err.Error()
		} else {
			st.SignatureValid = true
		}
	} else if !os.IsNotExist(sigErr) {
		// 読めなかったを「無い」と言わない（ReadError と同じ理由）。
		st.SignaturePresent = true
		st.SignatureError = sigErr.Error()
	}

	var m updater.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return st
	}
	st.ManifestVersion = m.Version
	st.Artifacts = len(m.Artifacts)
	st.SignedBy = m.SignedBy
	st.SignedAt = m.SignedAt
	// **失効した窓を「開いている」と言わない。** 端末は期限切れの降格許可を拒否する
	// ので、失効後も出し続けると画面だけが永久に警告を出す —— 本当に開いているときの
	// 警告が効かなくなる。判断は端末側 (checkNotADowngrade) と同じ条件にする。
	if m.AllowDowngrade && m.DowngradeNotAfter != nil && time.Now().Before(*m.DowngradeNotAfter) {
		st.DowngradeAllowedUntil = m.DowngradeNotAfter
	}

	// **版の一致だけでは足りません。**
	//
	// 同じ版のまま作り直すと（サーバ側の修正を配るときは普通に起きます）、
	// バイナリは変わるのにマニフェストの版は変わりません。版だけを見る検査は
	// 「確認しました」と言い、**エージェントはハッシュ不一致で更新を拒否します。**
	// 運用者からは、また「配れているのに誰も更新できない」状態に見えます。
	//
	// 2026-09-01、この検査自身がその食い違いを持っていました。
	//
	// **実体のハッシュはここで一緒に控えます。** このループで既に計算して
	// いるので、読み直しは要りません（対象は 13 件・約 115MB）。
	st.ContentHashes = make(map[string]string, len(m.Artifacts))
	// unreadable は、値を取れなかった配布物があったかどうかです（無いのではなく
	// 読めなかった）。ContentHashesComplete を倒すのに使います。
	unreadable := false
	for _, a := range m.Artifacts {
		f, err := os.Open(filepath.Join(binDir, a.Filename))
		if err != nil {
			if !os.IsNotExist(err) {
				unreadable = true
			}
			st.Missing = append(st.Missing, a.Filename)
			continue
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		_ = f.Close()
		if copyErr != nil {
			unreadable = true
			st.Mismatched = append(st.Mismatched, a.Filename)
			continue
		}
		onDisk := hex.EncodeToString(h.Sum(nil))
		st.ContentHashes[a.Filename] = onDisk
		if !strings.EqualFold(onDisk, a.SHA256) {
			st.Mismatched = append(st.Mismatched, a.Filename)
		}
	}
	st.ContentHashesComplete = !unreadable
	return st
}

// SignedManifestVersion は配布ディレクトリの release.json の版を、**署名が
// その release.json に対して正しいときだけ**返します。
//
// 端末の名乗る版が「配った版」かどうかを照合するために使います
// （agents/watchdog-status の集計）。CheckManifest と違い配布物のハッシュは
// 取りません —— 画面が 1 分ごとに引く集計で、数百 MB を読み直す理由はありません。
//
// 配布ディレクトリが未設定・release.json が無いときは ("", nil)（配っていない）。
// **読めない・署名が無い・合わないときは error を返します。** 照合先が 1 つ減る
// ことを黙ると、その版の端末がすべて「配布していない版」に見えます。
func SignedManifestVersion(binDir string) (string, error) {
	if binDir == "" {
		return "", nil
	}
	// #nosec G304 -- binDir は起動時に決まる配布ディレクトリ、ファイル名は定数。
	raw, err := os.ReadFile(filepath.Join(binDir, updater.ReleaseManifestName))
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("release.json を読めません: %w", err)
	}
	// #nosec G304 -- 同上。
	sig, err := os.ReadFile(filepath.Join(binDir, updater.ReleaseManifestSigName))
	if err != nil {
		return "", fmt.Errorf("release.json の署名を読めません: %w", err)
	}
	if err := manifestVerify(raw, strings.TrimSpace(string(sig))); err != nil {
		return "", fmt.Errorf("release.json の署名が合いません: %w", err)
	}
	var m updater.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("release.json を解釈できません: %w", err)
	}
	return m.Version, nil
}

// 署名待ちの状態を表す語。**指標のラベルに載せるので、値は有限で固定**です。
const (
	// StagedAwaitingSignature: 一覧が無い・署名が無い・合わない。署名する番。
	StagedAwaitingSignature = "awaiting_signature"
	// StagedAwaitingRestart: 正しく署名されている。api を再起動すると入れ替わる。
	StagedAwaitingRestart = "awaiting_restart"
	// StagedVersionNotRaised: 署名されておらず、置き場の版が配布中の版より
	// **新しくない**。署名する番ではなく、配るには版を上げる番。
	//
	// ★main から作り直すと、エージェントは新しいコードで焼かれますが
	// `server/VERSION` は署名済みの版のままです。置き場の中身は配布中と必ず
	// 違うので、これを awaiting_signature と呼ぶと**次の版上げまで警報が
	// 鳴り続けます**（実測 2026-11-06〜09、検証 EC2 で serving=1.4.38
	// image_version=1.4.38）。しかも署名しても端末は同じ版を受け取らず、
	// 版を据え置いた差し替え（#1249 で事件として追われた形）になるだけです。
	StagedVersionNotRaised = "version_not_raised"
)

// AllStagedStates は指標に出す状態の全部です（毎回すべてを書き出す —— AllFaultCauses と同じ理由）。
var AllStagedStates = []string{StagedAwaitingSignature, StagedAwaitingRestart, StagedVersionNotRaised}

// versionNotRaised は、置き場の版 staged が配布中の版 served より新しくないと
// **言い切れる**ときだけ true です。
//
// どちらかが空・版の形をしていない（`main-<sha>` や `unversioned`）ときは
// false —— 言い切れないものを「署名不要」に倒すと、本当の署名待ちを黙らせます。
func versionNotRaised(served, staged string) bool {
	if strings.TrimSpace(served) == "" || strings.TrimSpace(staged) == "" {
		return false
	}
	newer, err := updater.IsNewerVersion(served, staged)
	if err != nil {
		return false
	}
	return !newer
}

// StagedState は署名待ちの一式の状態です。
type StagedState struct {
	// Version は置き場の名前（= その配布物を焼いたイメージの版）です。
	// 署名するときの `releasegen --version` にはこれを渡します。
	Version string
	Dir     string
	// State は StagedAwaitingSignature・StagedAwaitingRestart・StagedVersionNotRaised のどれか。
	State string
	// Reason は署名待ちである理由（State が awaiting_signature のとき）、または
	// 版を上げる必要があること（version_not_raised のとき）。
	Reason string
}

// checkStaged は binDir/.staged/ を見て、署名待ちの一式を返します。
//
// 置き場は Place が常に 1 つに保ちます。万一複数あれば名前順で最後のものを
// 返します（判定に使うのではなく、見えるようにするためのものです）。
//
// servedVersion は配布中の署名済みの版（読めなければ空）です。署名されていない
// 置き場の版がそれより新しくなければ StagedVersionNotRaised を返します。
func checkStaged(binDir, servedVersion string) *StagedState {
	root := filepath.Join(binDir, StagedDirName)
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil // 署名待ちが無い（ふつうの状態）
	}
	var out *StagedState
	if err != nil {
		// **読めなかったを「無い」と言わない**（ReadError と同じ理由）。
		// 署名待ちがあるのかもしれないので、その形で見せる。
		return &StagedState{Dir: root, State: StagedAwaitingSignature,
			Reason: "署名待ちの置き場を読めません: " + err.Error()}
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		st := checkDir(dir, e.Name())
		s := &StagedState{Version: e.Name(), Dir: dir, State: StagedAwaitingRestart}
		if !st.Deliverable() {
			s.State = StagedAwaitingSignature
			s.Reason = st.Reason()
			if versionNotRaised(servedVersion, e.Name()) {
				s.State = StagedVersionNotRaised
				s.Reason = "配布中の版 " + servedVersion + " から版が上がっていません。" +
					"署名しても端末は同じ版を受け取らないので、配るには server/VERSION を上げて作り直します"
			}
		}
		out = s
	}
	return out
}
