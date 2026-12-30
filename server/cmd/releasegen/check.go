package main

import (
	"fmt"
	"io"

	"github.com/edr-platform/server/internal/agentdist"
)

// runCheck は配布ディレクトリが端末に配れる状態か（署名・中身・版）を、api が
// 起動時に見るのと同じ判定（agentdist.CheckManifest）で確かめる。配れるなら 0。
//
// 署名した一覧を配布ディレクトリへ入れる**前に**通すためにある。1.4.37 のときは
// 毎回この判定を呼ぶだけの使い捨てのプログラムを書いて走らせていた
// （scripts/release.sh publish がこれを呼ぶ）。
// runCheckFn は main が呼ぶ runCheck。試験が子プロセスの中でだけ差し替える
// （ベンダの公開鍵で検証するので、使い捨て鍵の一覧は配れない判定になるため。
// sameversion_test.go の TestSameVersionGuardExitsFiveThroughMain）。
var runCheckFn = runCheck

func runCheck(w io.Writer, dir, version string) int {
	st := agentdist.CheckManifest(dir, version)
	_, _ = fmt.Fprintf(w, "deliverable=%v cause=%q reason=%q\n", st.Deliverable(), st.Cause(), st.Reason())
	_, _ = fmt.Fprintf(w, "manifest=%s artifacts=%d sig_present=%v sig_valid=%v sig_err=%q signed_by=%s\n",
		st.ManifestVersion, st.Artifacts, st.SignaturePresent, st.SignatureValid, st.SignatureError, st.SignedBy)
	if len(st.Mismatched) > 0 || len(st.Missing) > 0 {
		_, _ = fmt.Fprintf(w, "mismatched=%v missing=%v\n", st.Mismatched, st.Missing)
	}
	// どのコミットから組んだか（provenance.go）。署名の対象の notes から読む。
	if m, err := readManifest(dir); err == nil {
		_, _ = fmt.Fprintln(w, "provenance "+describeProvenance(m))
	}
	for _, v := range st.Variants {
		_, _ = fmt.Fprintf(w, "variant %+v\n", v)
	}
	if !st.Deliverable() {
		return 1
	}
	return 0
}
