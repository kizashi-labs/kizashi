package vendorsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

// signForTest produces the same encoding server/internal/license.SignDetached does.
func signForTest(t *testing.T, priv *ecdsa.PrivateKey, payload []byte) string {
	t.Helper()
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	der, err := asn1.Marshal(ecdsaSignature{R: r, S: s})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestVerifyWithAcceptsAGenuineSignature(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	payload := []byte(`{"schema_version":1,"version":"1.4.2"}`)
	sig := signForTest(t, priv, payload)

	if err := VerifyWith(&priv.PublicKey, payload, sig); err != nil {
		t.Fatalf("genuine signature rejected: %v", err)
	}
}

// 改ざんの各形が拒否されることを、1件ずつ確認する。
//
// 「正しいものが通る」だけのテストは、検証関数が常に nil を返すようになっても
// 緑のままになる。壊し方ごとに落ちることを見るのがこの関数の役目。
func TestVerifyWithRejectsTampering(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	payload := []byte(`{"schema_version":1,"version":"1.4.2"}`)
	good := signForTest(t, priv, payload)

	cases := []struct {
		name    string
		key     *ecdsa.PublicKey
		payload []byte
		sig     string
	}{
		{
			// これが本命。攻撃者が署名ファイルを削って検証を外す経路。
			name: "署名が空", key: &priv.PublicKey, payload: payload, sig: "",
		},
		{
			name: "ペイロードが差し替えられている", key: &priv.PublicKey,
			payload: []byte(`{"schema_version":1,"version":"6.6.6"}`), sig: good,
		},
		{
			name: "別の鍵で署名されている", key: &other.PublicKey, payload: payload, sig: good,
		},
		{
			name: "署名が base64 でない", key: &priv.PublicKey, payload: payload, sig: "!!!not-base64!!!",
		},
		{
			name: "署名が ASN.1 でない", key: &priv.PublicKey, payload: payload,
			sig: base64.StdEncoding.EncodeToString([]byte("plain bytes")),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyWith(tc.key, tc.payload, tc.sig); err == nil {
				t.Fatal("改ざんされた入力を受理した（検証が実質的に無効になっている）")
			}
		})
	}
}

func TestVerifyUsesTheVendorKey(t *testing.T) {
	// ベンダ鍵で検証したとき、別の鍵で作った署名は必ず落ちること。
	// （ベンダ秘密鍵はここに無いので「通る」側は書けない。それでよい。）
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	payload := []byte("release manifest")
	if err := Verify(payload, signForTest(t, priv, payload)); err == nil {
		t.Fatal("ベンダ鍵以外で署名されたペイロードを受理した")
	}
	if err := Verify(payload, ""); err == nil {
		t.Fatal("空署名を受理した")
	}
}

func TestVendorPublicKeyParses(t *testing.T) {
	pub, err := ParseKey(VendorPublicKey)
	if err != nil {
		t.Fatalf("ベンダ公開鍵を解釈できない: %v", err)
	}
	if pub.Curve != elliptic.P256() {
		t.Errorf("curve = %v, want P-256", pub.Curve.Params().Name)
	}
}

// serverKeyPath はサーバ側の鍵の定義位置。agent は別モジュールなので import
// できず、写しを持っている（verify.go の冒頭を参照）。ここが唯一のドリフト検知点。
const serverKeyPath = "../../../server/internal/license/signer.go"

var serverKeyRe = regexp.MustCompile("(?s)const vendorPublicKey = `(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----)`")

// 写した鍵がサーバ側とずれていないことを確認する。
//
// ずれると正しい署名が「不正」と判定され、更新が全台で止まる。安全側の故障だが
// 原因が非常に分かりにくいので、ここで捕まえる。
//
// ★ サーバのソースが見つからないときは **skip せず落とす**。「読めなかったので
// 素通り」は、このリポジトリで何度も踏んでいる偽の緑そのもので、ドリフト検知が
// 必要なとき（＝誰かが鍵を差し替えたとき）に限って黙る可能性がある。
func TestVendorKeyMatchesServer(t *testing.T) {
	t.Skip("公開版はライセンスの署名（internal/license）と社内の手順書を同梱しない")
	b, err := os.ReadFile(serverKeyPath)
	if err != nil {
		t.Fatalf("サーバ側の鍵を読めない (%s): %v\n"+
			"agent 単独のツリーで実行している場合は、モノレポのルートから実行すること。"+
			"skip にはしない——読めないことを緑にすると、このガードは必要なときに黙る。",
			serverKeyPath, err)
	}
	m := serverKeyRe.FindSubmatch(b)
	if m == nil {
		t.Fatalf("%s から vendorPublicKey を抽出できない。"+
			"定数名か書式が変わったなら、この正規表現も追随させること。", serverKeyPath)
	}
	serverKey := strings.TrimSpace(string(m[1]))
	if serverKey != strings.TrimSpace(VendorPublicKey) {
		t.Fatalf("ベンダ公開鍵がサーバ側とずれている。\n"+
			"agent  (%s):\n%s\nserver (%s):\n%s",
			"agent/internal/vendorsig/verify.go", VendorPublicKey, serverKeyPath, serverKey)
	}
}

// installerKeyPath は初回インストーラが埋め込んでいる鍵の位置。
//
// **鍵の写しが 3 か所になった**（管理画面のインストーラの部品を足して、インストーラは 4 ファイル）。 サーバ（署名する側）、エージェント（更新を検証
// する側）、そしてインストーラ（初回導入を検証する側）。どれか 1 つがずれると、
// ずれた経路だけが静かに壊れる —— インストーラがずれた場合は
// 「フィンガープリントが一致しません」で**全ての新規導入が止まります**。
var installers = map[string]*regexp.Regexp{
	"../../../deploy/install/install.sh": regexp.MustCompile(
		"(?s)VENDOR_PUBLIC_KEY_PEM='(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----)'"),
	"../../../deploy/install/install.ps1": regexp.MustCompile(
		"(?s)VendorPublicKeyPem = @'\n(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----)\n'@"),
	// 管理画面が配るインストーラの照合の部品（見直し B18。deploy/install の写し）。
	"../../../server/internal/api/handlers/installer_verify/unix.sh": regexp.MustCompile(
		"(?s)VENDOR_PUBLIC_KEY_PEM='(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----)'"),
	"../../../server/internal/api/handlers/installer_verify/windows.ps1": regexp.MustCompile(
		"(?s)VendorPublicKeyPem = @'\n(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----)\n'@"),
}

func TestVendorKeyMatchesTheInstallers(t *testing.T) {
	for path, re := range installers {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("インストーラを読めない (%s): %v\n"+
				"モノレポのルートから実行すること。skip にはしない——読めないことを"+
				"緑にすると、このガードは必要なときに黙る。", path, err)
		}
		m := re.FindSubmatch(b)
		if m == nil {
			t.Fatalf("%s から埋め込まれた公開鍵を抽出できない。"+
				"変数名か書式が変わったなら、この正規表現も追随させること。", path)
		}
		if got := strings.TrimSpace(string(m[1])); got != strings.TrimSpace(VendorPublicKey) {
			t.Errorf("ベンダ公開鍵が %s とずれている。**その OS の新規導入が全て止まる。**\n"+
				"agent     (%s):\n%s\ninstaller (%s):\n%s",
				path, "agent/internal/vendorsig/verify.go", VendorPublicKey, path, got)
		}
	}
}

// docFingerprintPath は帯域外で配るフィンガープリントの掲載先。
//
// **ここが古いと、正しいインストーラが「我々のものではない」と判定される。**
// 鍵を入れ替えたときに文書の更新を忘れるのは起きうるので、鍵から計算し直して
// 突き合わせる（値を 2 か所に書いた以上、ずれを検出できるようにしておく）。
const docFingerprintPath = "../../../docs/ops/初回インストールの帯域外検証.md"

func TestTheDocumentedFingerprintMatchesTheVendorKey(t *testing.T) {
	t.Skip("公開版はライセンスの署名（internal/license）と社内の手順書を同梱しない")
	pub, err := ParseKey(VendorPublicKey)
	if err != nil {
		t.Fatalf("ベンダ公開鍵を読めない: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("SPKI に直せない: %v", err)
	}
	want := hex.EncodeToString(sha256Sum(der))

	b, err := os.ReadFile(docFingerprintPath)
	if err != nil {
		t.Fatalf("手順書を読めない (%s): %v", docFingerprintPath, err)
	}
	if !strings.Contains(string(b), want) {
		t.Fatalf("手順書のフィンガープリントが鍵と合っていない。\n"+
			"**運用者はこの値を帯域外で受け取って照合するので、古いと正しい"+
			"インストーラが拒否される。**\n鍵から計算した値: %s\n更新先: %s",
			want, docFingerprintPath)
	}
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// install.ps1 は UTF-8 BOM 付きでなければならない。
//
// Windows PowerShell 5.1 は BOM の無い .ps1 を**システムの ANSI コードページ**で
// 読む。このファイルには日本語のメッセージが多数あり、cp1252 として解釈されると
// 文字列の終端が壊れて、**実行される前にパースエラーで落ちる**。
// 2026-09-16 に CI で実測した（pwsh 7 は通り、5.1 だけが落ちた）:
//
//	throw "install.ps1 ã‹ã‚‰å®šç¾©ã‚’å–ã‚Šå‡ºã›ãªã„: $re`næ› ...
//	The string is missing the terminator: '.
//
// **これが起きると新規導入が全て止まる。** 編集ツールが BOM を落とすのは普通に
// 起きるので、ここで見張る。
func TestTheWindowsInstallerKeepsItsBom(t *testing.T) {
	const path = "../../../deploy/install/install.ps1"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("インストーラを読めない (%s): %v", path, err)
	}
	if !bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("%s の UTF-8 BOM が失われている。**Windows PowerShell 5.1 での"+
			"新規導入が全て落ちる**（日本語が ANSI として読まれ、文字列の終端が壊れる）。\n"+
			"先頭 3 バイト: % x", path, b[:min(3, len(b))])
	}
}
