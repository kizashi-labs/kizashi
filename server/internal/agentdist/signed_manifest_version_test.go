package agentdist

import "testing"

// 端末の版を「配った版」と照合するときの照合先。**署名がその release.json に
// 正しく対応しているときだけ**版を返す。版を上げて release.json だけ作り直し、
// 署名が前の版のまま（2026-09-16 に実際に起きた）なら、その版は端末に配れて
// いないので照合先に入れない。
func TestSignedManifestVersion(t *testing.T) {
	for _, tc := range []struct {
		name, manifest, sig, want string
		wantErr                   bool
	}{
		{"署名が正しい", `{"version":"1.4.21"}`, "sign", "1.4.21", false},
		{"署名が無い", `{"version":"1.4.21"}`, "", "", true},
		{"署名が前の版のまま", `{"version":"1.4.21"}`, "stale", "", true},
		// 配っていないのは失敗ではない。
		{"マニフェストが無い", "", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig := ""
			switch tc.sig {
			case "sign":
				sig = signFor(t, tc.manifest)
			case "stale":
				sig = signFor(t, `{"version":"1.4.20"}`)
			}
			got, err := SignedManifestVersion(manifestDir(t, tc.manifest, sig))
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("SignedManifestVersion = (%q, %v), want (%q, err=%v)", got, err, tc.want, tc.wantErr)
			}
		})
	}
	if got, err := SignedManifestVersion(""); got != "" || err != nil {
		t.Errorf("配布ディレクトリ未設定で (%q, %v)", got, err)
	}
}
