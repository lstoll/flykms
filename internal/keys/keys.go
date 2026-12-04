package keys

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	"lds.li/flykms/client/flykmsv1"
)

// ErrWrongKeyType is returned when an operation doesn't apply to a key's
// algorithm.
var ErrWrongKeyType = errors.New("operation not supported by key algorithm")

// ErrBadInput is returned for malformed operation inputs.
var ErrBadInput = errors.New("bad input")

type Algorithm = flykmsv1.Algorithm

const (
	EC_P256      = flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P256_SHA256
	EC_P384      = flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384
	RSA_PKCS1_2K = flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PKCS1_2048_SHA256
	RSA_PKCS1_3K = flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PKCS1_3072_SHA256
	RSA_PKCS1_4K = flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PKCS1_4096_SHA256
	RSA_PSS_3K   = flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PSS_3072_SHA256
	ED25519      = flykmsv1.Algorithm_ALGORITHM_ED25519
	AES_256_GCM  = flykmsv1.Algorithm_ALGORITHM_AES_256_GCM
	HMAC_SHA256  = flykmsv1.Algorithm_ALGORITHM_HMAC_SHA256
	ML_DSA_44    = flykmsv1.Algorithm_ALGORITHM_ML_DSA_44
	ML_DSA_65    = flykmsv1.Algorithm_ALGORITHM_ML_DSA_65
	ML_DSA_87    = flykmsv1.Algorithm_ALGORITHM_ML_DSA_87
)

// mldsaParams returns the ML-DSA parameter set for alg, if it is one.
func mldsaParams(alg Algorithm) (mldsa.Parameters, bool) {
	switch alg {
	case ML_DSA_44:
		return mldsa.MLDSA44(), true
	case ML_DSA_65:
		return mldsa.MLDSA65(), true
	case ML_DSA_87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// Key is unsealed key material ready for use.
type Key struct {
	alg    Algorithm
	signer crypto.Signer // asymmetric
	secret []byte        // symmetric
}

// Generate creates new key material for alg, returned in its sealed-material
// encoding (PKCS#8 for asymmetric keys, raw bytes for symmetric).
func Generate(alg Algorithm) ([]byte, error) {
	var priv any
	var err error
	switch alg {
	case EC_P256:
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case EC_P384:
		priv, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case RSA_PKCS1_2K:
		priv, err = rsa.GenerateKey(rand.Reader, 2048)
	case RSA_PKCS1_3K, RSA_PSS_3K:
		priv, err = rsa.GenerateKey(rand.Reader, 3072)
	case RSA_PKCS1_4K:
		priv, err = rsa.GenerateKey(rand.Reader, 4096)
	case ED25519:
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	case ML_DSA_44, ML_DSA_65, ML_DSA_87:
		params, _ := mldsaParams(alg)
		priv, err = mldsa.GenerateKey(params)
	case AES_256_GCM, HMAC_SHA256:
		b := make([]byte, 32)
		rand.Read(b)
		return b, nil
	default:
		return nil, fmt.Errorf("%w: unsupported algorithm %s", ErrBadInput, alg)
	}
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS8PrivateKey(priv)
}

// Parse loads sealed-material bytes for alg.
func Parse(alg Algorithm, material []byte) (*Key, error) {
	switch alg {
	case AES_256_GCM, HMAC_SHA256:
		if len(material) != 32 {
			return nil, fmt.Errorf("symmetric key material has wrong length")
		}
		return &Key{alg: alg, secret: material}, nil
	}
	priv, err := x509.ParsePKCS8PrivateKey(material)
	if err != nil {
		return nil, fmt.Errorf("parsing key material: %w", err)
	}
	s, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("key material is not a signer")
	}
	if params, ok := mldsaParams(alg); ok {
		mk, isML := priv.(*mldsa.PrivateKey)
		if !isML || mk.PublicKey().Parameters() != params {
			return nil, fmt.Errorf("key material does not match algorithm %s", alg)
		}
	}
	return &Key{alg: alg, signer: s}, nil
}

// PublicKey returns the PKIX DER public key, or nil for symmetric keys.
func (k *Key) PublicKey() ([]byte, error) {
	if k.signer == nil {
		return nil, nil
	}
	return x509.MarshalPKIXPublicKey(k.signer.Public())
}

func (k *Key) hash() crypto.Hash {
	switch k.alg {
	case EC_P384:
		return crypto.SHA384
	case ED25519:
		return 0
	}
	return crypto.SHA256
}

// Sign signs either a digest or data (exactly one non-nil). context is only
// valid for ML-DSA with data.
func (k *Key) Sign(digest, data, context []byte) ([]byte, error) {
	if k.signer == nil {
		return nil, ErrWrongKeyType
	}
	if (digest == nil) == (data == nil) {
		return nil, fmt.Errorf("%w: exactly one of digest or data is required", ErrBadInput)
	}
	if _, ok := mldsaParams(k.alg); ok {
		return k.signMLDSA(digest, data, context)
	}
	if len(context) > 0 {
		return nil, fmt.Errorf("%w: context is only supported for ML-DSA", ErrBadInput)
	}
	h := k.hash()
	if k.alg == ED25519 {
		if data == nil {
			return nil, fmt.Errorf("%w: Ed25519 signs data, not a digest", ErrBadInput)
		}
		return k.signer.Sign(nil, data, crypto.Hash(0))
	}
	if data != nil {
		hh := h.New()
		hh.Write(data)
		digest = hh.Sum(nil)
	}
	if len(digest) != h.Size() {
		return nil, fmt.Errorf("%w: digest must be %d bytes for %s", ErrBadInput, h.Size(), k.alg)
	}
	var opts crypto.SignerOpts = h
	if k.alg == RSA_PSS_3K {
		opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
	}
	return k.signer.Sign(rand.Reader, digest, opts)
}

func (k *Key) signMLDSA(mu, data, context []byte) ([]byte, error) {
	if data != nil {
		if len(context) > 255 {
			return nil, fmt.Errorf("%w: ML-DSA context must be at most 255 bytes", ErrBadInput)
		}
		return k.signer.Sign(nil, data, &mldsa.Options{Context: string(context)})
	}
	if len(context) > 0 {
		return nil, fmt.Errorf("%w: context can't be used with an external mu; it is part of mu", ErrBadInput)
	}
	if len(mu) != crypto.MLDSAMu.Size() {
		return nil, fmt.Errorf("%w: ML-DSA external mu must be %d bytes", ErrBadInput, crypto.MLDSAMu.Size())
	}
	return k.signer.Sign(nil, mu, crypto.MLDSAMu)
}

const ciphertextVersion = 0x01

func (k *Key) aead() (cipher.AEAD, error) {
	if k.alg != AES_256_GCM {
		return nil, ErrWrongKeyType
	}
	b, err := aes.NewCipher(k.secret)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

// Encrypt returns version || nonce || ciphertext || tag.
func (k *Key) Encrypt(plaintext, ad []byte) ([]byte, error) {
	a, err := k.aead()
	if err != nil {
		return nil, err
	}
	return a.Seal([]byte{ciphertextVersion}, nil, plaintext, ad), nil
}

func (k *Key) Decrypt(ciphertext, ad []byte) ([]byte, error) {
	a, err := k.aead()
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < 1 || ciphertext[0] != ciphertextVersion {
		return nil, fmt.Errorf("%w: unknown ciphertext version", ErrBadInput)
	}
	pt, err := a.Open(nil, nil, ciphertext[1:], ad)
	if err != nil {
		return nil, fmt.Errorf("%w: decryption failed", ErrBadInput)
	}
	return pt, nil
}

func (k *Key) MAC(data []byte) ([]byte, error) {
	if k.alg != HMAC_SHA256 {
		return nil, ErrWrongKeyType
	}
	m := hmac.New(sha256.New, k.secret)
	m.Write(data)
	return m.Sum(nil), nil
}

func (k *Key) VerifyMAC(data, mac []byte) (bool, error) {
	want, err := k.MAC(data)
	if err != nil {
		return false, err
	}
	return hmac.Equal(want, mac), nil
}
