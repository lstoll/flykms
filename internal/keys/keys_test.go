package keys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"lds.li/flykms/internal/handlepb"
)

func mk() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func TestHandleSealOpen(t *testing.T) {
	k1, k2 := mk(), mk()
	m1, err := NewMaster("k1", map[string][]byte{"k1": k1})
	if err != nil {
		t.Fatal(err)
	}
	hdr := &handlepb.HandleHeader{KeyId: []byte("0123456789abcdef"), Algorithm: AES_256_GCM, Binding: &handlepb.HandleHeader_Policy{Policy: "p"}}
	h, err := m1.Seal(hdr, []byte("material"))
	if err != nil {
		t.Fatal(err)
	}
	got, mat, err := m1.Open(h)
	if err != nil {
		t.Fatal(err)
	}
	if string(mat) != "material" || got.GetPolicy() != "p" || got.GetMasterKeyId() != "k1" {
		t.Fatalf("got %v %q", got, mat)
	}

	// Rotation: k2 active, k1 still opens old handles; rewrapped handles use k2.
	m2, err := NewMaster("k2", map[string][]byte{"k1": k1, "k2": k2})
	if err != nil {
		t.Fatal(err)
	}
	got, mat, err = m2.Open(h)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := m2.Seal(got, mat)
	if err != nil {
		t.Fatal(err)
	}
	if g, _, err := m2.Open(h2); err != nil || g.GetMasterKeyId() != "k2" {
		t.Fatalf("rewrapped: %v %v", g, err)
	}
	// Old master alone can't open the rewrapped handle.
	if _, _, err := m1.Open(h2); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("want ErrInvalidHandle, got %v", err)
	}

	// Tampering with the header (e.g. swapping the policy) is detected.
	other, _ := m1.Seal(&handlepb.HandleHeader{KeyId: hdr.KeyId, Algorithm: AES_256_GCM, Binding: &handlepb.HandleHeader_Policy{Policy: "admin"}}, []byte("x"))
	hp := strings.Split(h, ".")
	op := strings.Split(other, ".")
	forged := hp[0] + "." + op[1] + "." + hp[2]
	if _, _, err := m1.Open(forged); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("forged: want ErrInvalidHandle, got %v", err)
	}
	// A different master key with the same ID is rejected.
	m3, _ := NewMaster("k1", map[string][]byte{"k1": mk()})
	if _, _, err := m3.Open(h); !errors.Is(err, ErrInvalidHandle) {
		t.Fatalf("foreign master: want ErrInvalidHandle, got %v", err)
	}
}

func TestSignAlgorithms(t *testing.T) {
	msg := []byte("hello")
	for _, alg := range []Algorithm{EC_P256, EC_P384, RSA_PKCS1_2K, RSA_PSS_3K, ED25519} {
		t.Run(alg.String(), func(t *testing.T) {
			mat, err := Generate(alg)
			if err != nil {
				t.Fatal(err)
			}
			k, err := Parse(alg, mat)
			if err != nil {
				t.Fatal(err)
			}
			der, _ := k.PublicKey()
			pub, err := x509.ParsePKIXPublicKey(der)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := k.Sign(nil, msg, nil)
			if err != nil {
				t.Fatal(err)
			}
			var ok bool
			switch alg {
			case EC_P256:
				d := sha256.Sum256(msg)
				ok = ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], sig)
				// Pre-hashed digest path too.
				sig2, err := k.Sign(d[:], nil, nil)
				if err != nil || !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], sig2) {
					t.Fatalf("digest sign: %v", err)
				}
				if _, err := k.Sign([]byte("short"), nil, nil); !errors.Is(err, ErrBadInput) {
					t.Fatalf("short digest: %v", err)
				}
			case EC_P384:
				d := sha512.Sum384(msg)
				ok = ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], sig)
			case RSA_PKCS1_2K:
				d := sha256.Sum256(msg)
				ok = rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA256, d[:], sig) == nil
			case RSA_PSS_3K:
				d := sha256.Sum256(msg)
				ok = rsa.VerifyPSS(pub.(*rsa.PublicKey), crypto.SHA256, d[:], sig, nil) == nil
			case ED25519:
				ok = ed25519.Verify(pub.(ed25519.PublicKey), msg, sig)
				if _, err := k.Sign(make([]byte, 32), nil, nil); !errors.Is(err, ErrBadInput) {
					t.Fatalf("ed25519 digest: %v", err)
				}
			}
			if !ok {
				t.Fatal("signature did not verify")
			}
			if _, err := k.Encrypt(msg, nil); !errors.Is(err, ErrWrongKeyType) {
				t.Fatalf("encrypt with signing key: %v", err)
			}
		})
	}
}

func TestSymmetric(t *testing.T) {
	mat, _ := Generate(AES_256_GCM)
	k, _ := Parse(AES_256_GCM, mat)
	ct, err := k.Encrypt([]byte("secret"), []byte("ad"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k.Decrypt(ct, []byte("ad"))
	if err != nil || string(pt) != "secret" {
		t.Fatalf("decrypt: %q %v", pt, err)
	}
	if _, err := k.Decrypt(ct, []byte("other")); err == nil {
		t.Fatal("wrong AD decrypted")
	}
	if _, err := k.Sign(nil, []byte("x"), nil); !errors.Is(err, ErrWrongKeyType) {
		t.Fatalf("sign with aes: %v", err)
	}

	mat, _ = Generate(HMAC_SHA256)
	h, _ := Parse(HMAC_SHA256, mat)
	mac, err := h.MAC([]byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := h.VerifyMAC([]byte("data"), mac); !ok {
		t.Fatal("mac did not verify")
	}
	if ok, _ := h.VerifyMAC([]byte("datb"), mac); ok {
		t.Fatal("wrong data verified")
	}
	if bytes.Equal(mat, mac) {
		t.Fatal("nonsense")
	}
}

func TestMLDSA(t *testing.T) {
	msg := []byte("hello")
	for _, alg := range []Algorithm{ML_DSA_44, ML_DSA_65, ML_DSA_87} {
		t.Run(alg.String(), func(t *testing.T) {
			mat, err := Generate(alg)
			if err != nil {
				t.Fatal(err)
			}
			k, err := Parse(alg, mat)
			if err != nil {
				t.Fatal(err)
			}
			der, _ := k.PublicKey()
			p, err := x509.ParsePKIXPublicKey(der)
			if err != nil {
				t.Fatal(err)
			}
			pub := p.(*mldsa.PublicKey)

			sig, err := k.Sign(nil, msg, []byte("ctx"))
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: "ctx"}); err != nil {
				t.Fatalf("pure with context: %v", err)
			}
			if mldsa.Verify(pub, msg, sig, nil) == nil {
				t.Fatal("verified with wrong context")
			}

			// External mu, computed as in FIPS 204: SHAKE256(tr || 0 || len(ctx) || ctx || M).
			tr := sha3.SumSHAKE256(pub.Bytes(), 64)
			mu := sha3.SumSHAKE256(append(append(tr, 0, 0), msg...), 64)
			sig, err = k.Sign(mu, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
				t.Fatalf("external mu: %v", err)
			}

			for name, tc := range map[string]struct{ digest, data, ctx []byte }{
				"short mu":     {digest: mu[:32]},
				"mu + context": {digest: mu, ctx: []byte("x")},
				"long context": {data: msg, ctx: make([]byte, 256)},
			} {
				if _, err := k.Sign(tc.digest, tc.data, tc.ctx); !errors.Is(err, ErrBadInput) {
					t.Errorf("%s: want ErrBadInput, got %v", name, err)
				}
			}
		})
	}
	// Material for one parameter set is rejected under another.
	mat, _ := Generate(ML_DSA_44)
	if _, err := Parse(ML_DSA_65, mat); err == nil {
		t.Fatal("ML-DSA-44 material parsed as ML-DSA-65")
	}
	// Context is ML-DSA only.
	mat, _ = Generate(ED25519)
	k, _ := Parse(ED25519, mat)
	if _, err := k.Sign(nil, msg, []byte("ctx")); !errors.Is(err, ErrBadInput) {
		t.Fatalf("ed25519 context: %v", err)
	}
}
