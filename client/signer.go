package client

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha3"
	"crypto/x509"
	"fmt"
	"io"
	"time"

	"lds.li/flykms/client/flykmsv1"
)

// Signer is a [crypto.Signer] backed by a flykms asymmetric key, usable with
// crypto/x509, crypto/tls, JOSE libraries, etc.
type Signer struct {
	c       *Client
	handle  string
	info    *flykmsv1.KeyInfo
	pub     crypto.PublicKey
	timeout time.Duration
}

var _ crypto.Signer = (*Signer)(nil)

// Signer fetches the public key for handle and returns a crypto.Signer for it.
func (c *Client) Signer(ctx context.Context, handle string) (*Signer, error) {
	info, err := c.KeyInfo(ctx, handle)
	if err != nil {
		return nil, err
	}
	if len(info.GetPublicKey()) == 0 {
		return nil, fmt.Errorf("flykms: key %s (%s) is not an asymmetric signing key", info.GetKeyId(), info.GetAlgorithm())
	}
	pub, err := x509.ParsePKIXPublicKey(info.GetPublicKey())
	if err != nil {
		return nil, fmt.Errorf("flykms: parsing public key: %w", err)
	}
	return &Signer{c: c, handle: handle, info: info, pub: pub, timeout: 30 * time.Second}, nil
}

// Public returns the key's public key.
func (s *Signer) Public() crypto.PublicKey { return s.pub }

// Info returns the key's metadata.
func (s *Signer) Info() *flykmsv1.KeyInfo { return s.info }

// Sign implements crypto.Signer. rand is ignored.
//
//   - Ed25519: digest is the message and opts.HashFunc() must be 0.
//   - ML-DSA: with opts.HashFunc() == 0, digest is the message (use
//     *mldsa.Options for a context); with crypto.MLDSAMu, digest is the
//     64-byte external mu (see [MLDSAMu]).
//   - RSA-PSS: opts must be *rsa.PSSOptions.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	return s.SignContext(ctx, digest, opts)
}

// SignContext is Sign with a caller-supplied context.
func (s *Signer) SignContext(ctx context.Context, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil {
		// Treated as "no pre-hash", as crypto/mldsa and crypto/ed25519 do.
		opts = crypto.Hash(0)
	}
	if err := checkOpts(s.info.GetAlgorithm(), opts); err != nil {
		return nil, err
	}
	req := &flykmsv1.SignRequest{Handle: s.handle}
	switch {
	case s.info.GetAlgorithm() == flykmsv1.Algorithm_ALGORITHM_ED25519,
		isMLDSA(s.info.GetAlgorithm()) && opts.HashFunc() == 0:
		req.Input = &flykmsv1.SignRequest_Data{Data: digest}
		if mo, ok := opts.(*mldsa.Options); ok && mo != nil {
			req.Context = []byte(mo.Context)
		}
	default:
		req.Input = &flykmsv1.SignRequest_Digest{Digest: digest}
	}
	res, err := s.c.api.Sign(ctx, req)
	if err != nil {
		return nil, err
	}
	return res.GetSignature(), nil
}

func checkOpts(alg flykmsv1.Algorithm, opts crypto.SignerOpts) error {
	var want crypto.Hash
	pss, isPSS := opts.(*rsa.PSSOptions)
	if isPSS && pss == nil {
		return fmt.Errorf("flykms: nil *rsa.PSSOptions")
	}
	if isMLDSA(alg) {
		if h := opts.HashFunc(); h != 0 && h != crypto.MLDSAMu {
			return fmt.Errorf("flykms: ML-DSA key requires hash 0 (pure) or crypto.MLDSAMu, got %v", h)
		}
		return nil
	}
	switch alg {
	case flykmsv1.Algorithm_ALGORITHM_ED25519:
		if opts.HashFunc() != 0 {
			return fmt.Errorf("flykms: Ed25519 key only supports pure Ed25519 (hash 0), got %v", opts.HashFunc())
		}
		return nil
	case flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384:
		want = crypto.SHA384
	case flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PSS_3072_SHA256:
		if !isPSS {
			return fmt.Errorf("flykms: RSA-PSS key requires *rsa.PSSOptions")
		}
		// The service always signs with a salt as long as the hash.
		if pss.SaltLength != rsa.PSSSaltLengthEqualsHash && pss.SaltLength != crypto.SHA256.Size() {
			return fmt.Errorf("flykms: RSA-PSS key only supports salt length equal to the hash (rsa.PSSSaltLengthEqualsHash), got %d", pss.SaltLength)
		}
		want = crypto.SHA256
	case flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P256_SHA256,
		flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PKCS1_2048_SHA256,
		flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PKCS1_3072_SHA256,
		flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PKCS1_4096_SHA256:
		if isPSS {
			return fmt.Errorf("flykms: key %s does not support PSS", alg)
		}
		want = crypto.SHA256
	default:
		return fmt.Errorf("flykms: algorithm %s cannot sign", alg)
	}
	if opts.HashFunc() != want {
		return fmt.Errorf("flykms: key %s requires hash %v, got %v", alg, want, opts.HashFunc())
	}
	return nil
}

func isMLDSA(alg flykmsv1.Algorithm) bool {
	switch alg {
	case flykmsv1.Algorithm_ALGORITHM_ML_DSA_44,
		flykmsv1.Algorithm_ALGORITHM_ML_DSA_65,
		flykmsv1.Algorithm_ALGORITHM_ML_DSA_87:
		return true
	}
	return false
}

// MLDSAMu computes the ML-DSA external mu message representative (FIPS 204
// Algorithm 7 / RFC 9881) for message and context under pub, so a large
// message can be signed without sending it: pass the result to Sign with
// crypto.MLDSAMu. The signature verifies against message and context.
func MLDSAMu(pub *mldsa.PublicKey, message []byte, context string) ([]byte, error) {
	if len(context) > 255 {
		return nil, fmt.Errorf("flykms: ML-DSA context must be at most 255 bytes")
	}
	tr := sha3.SumSHAKE256(pub.Bytes(), 64)
	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0, byte(len(context))})
	h.Write([]byte(context))
	h.Write(message)
	mu := make([]byte, 64)
	h.Read(mu)
	return mu, nil
}
