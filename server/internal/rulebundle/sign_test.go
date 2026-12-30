package rulebundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

// 署名したものが、同じ鍵で検証できること。
//
// **Sign と Verify が同じバイト列を見ていることを確かめる。** 片方だけが
// 作り直すと、署名は作れるのに検証だけが落ちる —— 配ってから気づく形になる。
func TestSignThenVerifyRoundTrip(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("鍵: %v", err)
	}
	b, err := Build([]Rule{{Name: "a", Content: "rule A { condition: true }"}}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	raw, sig, err := Sign(b, k)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := verifySignature(&k.PublicKey, raw, sig); err != nil {
		t.Errorf("**自分で署名したものを検証できません。** Sign と Verify が"+
			"違うバイト列を見ています: %v", err)
	}
}

// 署名後にバンドルを触ると検証が落ちること。
func TestSignatureBreaksIfBundleChanges(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("鍵: %v", err)
	}
	b, err := Build([]Rule{{Name: "a", Content: "x"}}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	_, sig, err := Sign(b, k)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	b.YARA[0].Content = "y" // 署名後に中身を差し替える
	raw2, err := b.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := verifySignature(&k.PublicKey, raw2, sig); !errors.Is(err, ErrBadSignature) {
		t.Errorf("**署名後に書き換えた中身が通りました。** err=%v", err)
	}
}
