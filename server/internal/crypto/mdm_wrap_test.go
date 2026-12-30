package tenantcrypto

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

// MDM の連携資格情報（APNs の .p12・ABM の .p7m・Android Enterprise の
// サービスアカウント JSON・SCEP の共有秘密）は MDM_MASTER_KEY で包んで
// mdm_integrations.credentials_encrypted に置かれる。ハンドラは
// MDMCiphertextEnvelope で「包んだ行か、昔の平文の行か」を見分け、包んだ行だけを
// MDMUnwrapCredential に渡す（mdm_integration_handler.go・mdm_enrollment_handler.go）。
//
// この 3 関数は台帳 P2-1 の再測定（2026-12-07、CI の main@cff9d5e4）で
// **カバレッジ 0%** だった。鍵の読み込みが sync.Once なので、試験ごとに戻す。

func resetMDMKey(t *testing.T) {
	t.Helper()
	mdmKeyOnce = sync.Once{}
	mdmKey = nil
	mdmKeyErr = nil
	t.Cleanup(func() {
		mdmKeyOnce = sync.Once{}
		mdmKey = nil
		mdmKeyErr = nil
	})
}

// setMDMKey は実行時に作った鍵を MDM_MASTER_KEY に入れる（固定の値を置かない）。
func setMDMKey(t *testing.T, n int) []byte {
	t.Helper()
	resetMDMKey(t)
	k := make([]byte, n)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MDM_MASTER_KEY", base64.StdEncoding.EncodeToString(k))
	return k
}

func TestMDMWrapRoundTrip(t *testing.T) {
	setMDMKey(t, mdmKeySize)

	for _, pt := range [][]byte{
		[]byte(`{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\n..."}`),
		{0x30, 0x82, 0x0a, 0x01}, // .p12 は DER（SEQUENCE）で始まる
		{},
	} {
		ct, err := MDMWrapCredential(pt)
		if err != nil {
			t.Fatalf("wrap: %v", err)
		}
		if len(pt) > 0 && bytes.Contains(ct, pt) {
			t.Fatalf("包んだ後にも平文がそのまま入っている")
		}
		if want := 4 + mdmNonceSize + len(pt) + 16; len(ct) != want {
			t.Fatalf("長さ %d、期待 %d（版 4 + nonce 12 + 平文 + タグ 16）", len(ct), want)
		}
		if !MDMCiphertextEnvelope(ct) {
			t.Fatalf("包んだ物を包んだ物と見分けられない")
		}
		got, err := MDMUnwrapCredential(ct)
		if err != nil {
			t.Fatalf("unwrap: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("戻した値が違う: %q != %q", got, pt)
		}
	}
}

func TestMDMWrapUsesFreshNonce(t *testing.T) {
	setMDMKey(t, mdmKeySize)
	pt := []byte("scep-shared-secret")
	a, err := MDMWrapCredential(pt)
	if err != nil {
		t.Fatal(err)
	}
	b, err := MDMWrapCredential(pt)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a[4:4+mdmNonceSize], b[4:4+mdmNonceSize]) {
		t.Fatal("同じ平文を 2 回包んで nonce が同じだった（GCM で nonce の再利用は鍵の漏洩に繋がる）")
	}
	if bytes.Equal(a, b) {
		t.Fatal("同じ平文から同じ暗号文が出た")
	}
}

// 鍵が無いときは番兵のエラーを返す。ハンドラは errors.Is で見て、開発環境に限り
// 平文で置く（それ以外のエラーは 500 で断る）。番兵が別のエラーに化けると、
// 鍵の無い環境で MDM の登録が一切できなくなる。
func TestMDMKeyMissingIsTheSentinel(t *testing.T) {
	resetMDMKey(t)
	t.Setenv("MDM_MASTER_KEY", "")

	if _, err := MDMWrapCredential([]byte("x")); !errors.Is(err, ErrMDMKeyMissing) {
		t.Fatalf("wrap: ErrMDMKeyMissing を期待、got %v", err)
	}
	blob := make([]byte, 4+mdmNonceSize+16)
	binary.BigEndian.PutUint32(blob, mdmCipherVersion)
	if _, err := MDMUnwrapCredential(blob); !errors.Is(err, ErrMDMKeyMissing) {
		t.Fatalf("unwrap: ErrMDMKeyMissing を期待、got %v", err)
	}
}

// 鍵の設定が壊れているときは、鍵が無いのと区別する。区別しないと、ハンドラは
// 「開発環境だから平文で置く」へ落ち、本番で資格情報を平文のまま保存する。
func TestMDMMalformedKeyIsNotTreatedAsMissing(t *testing.T) {
	cases := map[string]string{
		"base64 でない": "!!!not-base64!!!",
		"16 バイト":     base64.StdEncoding.EncodeToString(make([]byte, 16)),
		"33 バイト":     base64.StdEncoding.EncodeToString(make([]byte, 33)),
	}
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			resetMDMKey(t)
			t.Setenv("MDM_MASTER_KEY", v)
			_, err := MDMWrapCredential([]byte("x"))
			if err == nil {
				t.Fatal("壊れた鍵で包めてしまった")
			}
			if errors.Is(err, ErrMDMKeyMissing) {
				t.Fatalf("壊れた鍵を「鍵が無い」と報告した（平文保存へ落ちる）: %v", err)
			}
		})
	}
}

func TestMDMUnwrapRejectsTamperingAndWrongKey(t *testing.T) {
	setMDMKey(t, mdmKeySize)
	ct, err := MDMWrapCredential([]byte("apns-p12-password"))
	if err != nil {
		t.Fatal(err)
	}

	// 暗号文・タグ・nonce のどこを 1 ビット変えても開けない（GCM の認証）。
	for _, i := range []int{4, 4 + mdmNonceSize, len(ct) - 1} {
		bad := append([]byte(nil), ct...)
		bad[i] ^= 0x01
		if pt, err := MDMUnwrapCredential(bad); err == nil {
			t.Fatalf("位置 %d を書き換えた暗号文が開けた: %q", i, pt)
		}
	}

	// 鍵を入れ替えたら、前の鍵で包んだ物は開けない。
	setMDMKey(t, mdmKeySize)
	if pt, err := MDMUnwrapCredential(ct); err == nil {
		t.Fatalf("別の鍵で開けてしまった: %q", pt)
	}
}

func TestMDMUnwrapRejectsShortAndUnknownVersion(t *testing.T) {
	setMDMKey(t, mdmKeySize)

	if _, err := MDMUnwrapCredential(make([]byte, 4+mdmNonceSize+15)); err == nil ||
		!strings.Contains(err.Error(), "too short") {
		t.Fatalf("短すぎる入力を断らない: %v", err)
	}

	ct, err := MDMWrapCredential([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(ct[0:4], 2)
	if _, err := MDMUnwrapCredential(ct); err == nil ||
		!strings.Contains(err.Error(), "version 2") {
		t.Fatalf("知らない版を断らない: %v", err)
	}
}

// 封筒の判定は、昔の平文の行を「包んだ行」と読み違えないことが大事。読み違えると
// MDMUnwrapCredential が失敗し、それまで動いていた連携が「unwrap:」で止まる。
func TestMDMCiphertextEnvelopeLeavesLegacyPlaintextAlone(t *testing.T) {
	legacy := map[string][]byte{
		"AE の JSON":           []byte(`{"type":"service_account","project_id":"p"}`),
		".p12 (DER)":          append([]byte{0x30, 0x82, 0x0a, 0x01}, make([]byte, 64)...),
		"ABM の .p7m (S/MIME)": []byte("MIME-Version: 1.0\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\n"),
		"空":                   {},
		"封筒より短い":              {0, 0, 0, 1, 0, 0},
	}
	for name, b := range legacy {
		if MDMCiphertextEnvelope(b) {
			t.Errorf("%s を包んだ行と判定した", name)
		}
	}

	// ちょうど見出しの長さで版 1 なら封筒とみなす（境界）。
	hdr := make([]byte, 4+mdmNonceSize)
	binary.BigEndian.PutUint32(hdr, mdmCipherVersion)
	if !MDMCiphertextEnvelope(hdr) {
		t.Error("版 1 の見出しを封筒と判定しない")
	}
	binary.BigEndian.PutUint32(hdr, 2)
	if MDMCiphertextEnvelope(hdr) {
		t.Error("版 2 を封筒と判定した")
	}
}

// integration.go: 暗号化器を gin と標準の context に出し入れする。
func TestEncryptorContextHelpers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	enc := NewEncryptor(NewInMemoryKeyStore())

	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	if EncryptorFromGin(c) != nil {
		t.Fatal("未設定なのに暗号化器が返った")
	}
	WithEncryptor(c, enc)
	if EncryptorFromGin(c) != enc {
		t.Fatal("gin に入れた暗号化器が戻らない")
	}
	c.Set(string(encryptorKey), "not-an-encryptor")
	if EncryptorFromGin(c) != nil {
		t.Fatal("型の違う値を暗号化器として返した")
	}

	ctx := context.Background()
	if EncryptorFromCtx(ctx) != nil {
		t.Fatal("未設定なのに暗号化器が返った（context）")
	}
	if EncryptorFromCtx(ContextWithEncryptor(ctx, enc)) != enc {
		t.Fatal("context に入れた暗号化器が戻らない")
	}
	if EncryptorFromCtx(context.WithValue(ctx, encryptorKey, 42)) != nil {
		t.Fatal("型の違う値を暗号化器として返した（context）")
	}
}
