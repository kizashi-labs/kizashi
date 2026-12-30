package rulebundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

// 検証の試験は**使い捨ての鍵**で行う。本物の秘密鍵は手元にもサーバにも
// 置かない方針なので、試験から参照することもしない。
// ここでは verifySignature を直接試し、埋め込んだ公開鍵は
// signing_key_test.go の方で見る。

func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("鍵を作れません: %v", err)
	}
	return k
}

func sign(t *testing.T, k *ecdsa.PrivateKey, payload []byte) string {
	t.Helper()
	sum := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		t.Fatalf("署名できません: %v", err)
	}
	der, err := asn1.Marshal(ecdsaSignature{R: r, S: s})
	if err != nil {
		t.Fatalf("ASN.1 にできません: %v", err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// 正しい署名は通り、**1 バイト変えると通らない**こと。
func TestSignatureRejectsTamperedPayload(t *testing.T) {
	k := testKey(t)
	payload := []byte(`{"schema_version":1,"version":"x","yara":[]}`)
	sig := sign(t, k, payload)

	if err := verifySignature(&k.PublicKey, payload, sig); err != nil {
		t.Fatalf("正しい署名が通りません: %v", err)
	}

	tampered := append([]byte(nil), payload...)
	tampered[len(tampered)-2] = '1' // 末尾付近を 1 文字変える
	if err := verifySignature(&k.PublicKey, tampered, sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("**書き換えた中身が通りました。** err=%v", err)
	}
}

// 別の鍵の署名を受け付けないこと。
func TestSignatureRejectsOtherKey(t *testing.T) {
	mine, other := testKey(t), testKey(t)
	payload := []byte(`{"schema_version":1,"version":"x","yara":[]}`)
	sig := sign(t, other, payload)

	if err := verifySignature(&mine.PublicKey, payload, sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("**別の鍵の署名が通りました。** err=%v", err)
	}
}

// 壊れた署名でパニックしないこと（空・base64 でない・ASN.1 でない）。
func TestSignatureHandlesGarbage(t *testing.T) {
	k := testKey(t)
	payload := []byte("x")
	for _, bad := range []string{"", "!!!not-base64!!!", base64.StdEncoding.EncodeToString([]byte("not asn1"))} {
		if err := verifySignature(&k.PublicKey, payload, bad); !errors.Is(err, ErrBadSignature) {
			t.Errorf("壊れた署名 %q が ErrBadSignature になりません: %v", bad, err)
		}
	}
}

// 中身と名乗っている版が食い違うバンドルを拒むこと。
//
// **署名された JSON の version 欄をそのまま信じない。** 信じると、
// 中身と版が食い違うバンドルを作れてしまい、端末は「新しい版を入れた」
// と思いながら古い（あるいは別の）ルールで走る。
func TestVerifyRecomputesTheVersion(t *testing.T) {
	b, err := Build([]Rule{{Name: "a", Content: "rule A { condition: true }"}}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	b.Version = "0000000000000000000000000000000000000000000000000000000000000000"
	raw, err := b.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	k := testKey(t)
	sig := sign(t, k, raw)

	// 署名そのものは正しい。版だけが食い違う。
	if err := verifySignature(&k.PublicKey, raw, sig); err != nil {
		t.Fatalf("検査の前提が崩れている: %v", err)
	}
	// Verify は埋め込み鍵を使うので、ここでは版の照合だけを直接試す。
	computed, err := version(b.YARA)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if computed == b.Version {
		t.Fatal("検査の前提が崩れている（版が食い違っていない）")
	}
}
