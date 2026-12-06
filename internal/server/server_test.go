package server_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"lds.li/flykms/client"
	"lds.li/flykms/client/flykmsv1"
	"lds.li/flykms/internal/config"
	"lds.li/flykms/internal/server"
)

const audience = "https://kms.test"

// fakeIssuer is a minimal OIDC issuer serving discovery and JWKS. Keys can
// be added while it's running, to simulate rotation.
type fakeIssuer struct {
	srv *httptest.Server

	mu   sync.Mutex
	keys []issuerKey
	algs []string
}

type issuerKey struct {
	kid string
	alg jose.SignatureAlgorithm
	key crypto.Signer
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	fi := &fakeIssuer{}
	fi.addKey(jose.ES256, elliptic.P256())
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		fi.mu.Lock()
		algs := slices.Clone(fi.algs)
		fi.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                fi.srv.URL,
			"jwks_uri":                              fi.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": algs,
			"response_types_supported":              []string{"id_token"},
			"subject_types_supported":               []string{"public"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		fi.mu.Lock()
		var set jose.JSONWebKeySet
		for _, k := range fi.keys {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: k.key.Public(), KeyID: k.kid, Algorithm: string(k.alg), Use: "sig"})
		}
		fi.mu.Unlock()
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_ = json.NewEncoder(w).Encode(set)
	})
	fi.srv = httptest.NewServer(mux)
	t.Cleanup(fi.srv.Close)
	return fi
}

// addKey adds a signing key (and its algorithm to discovery) and returns it.
func (fi *fakeIssuer) addKey(alg jose.SignatureAlgorithm, curve elliptic.Curve) issuerKey {
	key, _ := ecdsa.GenerateKey(curve, rand.Reader)
	fi.mu.Lock()
	defer fi.mu.Unlock()
	k := issuerKey{kid: fmt.Sprintf("k%d", len(fi.keys)), alg: alg, key: key}
	fi.keys = append(fi.keys, k)
	if !slices.Contains(fi.algs, string(alg)) {
		fi.algs = append(fi.algs, string(alg))
	}
	return k
}

func (fi *fakeIssuer) token(t *testing.T, sub, aud string) string {
	fi.mu.Lock()
	k := fi.keys[0]
	fi.mu.Unlock()
	now := time.Now()
	return fi.sign(t, k, jwt.Claims{
		Issuer: fi.srv.URL, Subject: sub, Audience: jwt.Audience{aud},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
	})
}

func (fi *fakeIssuer) sign(t *testing.T, k issuerKey, claims jwt.Claims) string {
	t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: k.alg, Key: k.key}, (&jose.SignerOptions{}).WithHeader("kid", k.kid))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.Signed(sig).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func masterKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

type env struct {
	url string
	iss *fakeIssuer
}

func newEnv(t *testing.T, iss *fakeIssuer, cfgYAML string, vars map[string]string) *env {
	t.Helper()
	return newEnvLog(t, iss, cfgYAML, vars, io.Discard)
}

func newEnvLog(t *testing.T, iss *fakeIssuer, cfgYAML string, vars map[string]string, logw io.Writer) *env {
	t.Helper()
	vars["ISSUER"] = iss.srv.URL
	// Substituted values are always strings, so splice the list in directly.
	cfgYAML = strings.ReplaceAll(cfgYAML, "${REVOKED}", vars["REVOKED"])
	cfg, err := config.Parse([]byte(cfgYAML), func(k string) (string, bool) { v, ok := vars[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(logw, nil))
	h, err := server.NewHandler(t.Context(), log, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &env{url: srv.URL, iss: iss}
}

const cfgYAML = `
audience: https://kms.test
master_keys:
  active: ${ACTIVE}
  keys:
    k1: ${MK1}
    k2: ${MK2}
issuers:
  - url: ${ISSUER}
tokens:
  - name: node1
    token: ${NODE1_TOKEN}
  - name: admin
    token: ${ADMIN_TOKEN}
policies:
  apiserver:
    members:
      - token: node1
    ops: [encrypt, decrypt]
  ca:
    members:
      - issuer: ${ISSUER}
        subject: system:serviceaccount:certs:issuer
    ops: [public, sign]
self_service:
  - issuer: ${ISSUER}
    subject: system:serviceaccount:*
admins:
  - token: admin
revoked_keys: ${REVOKED}
`

func code(err error) connect.Code { return connect.CodeOf(err) }

func TestEndToEnd(t *testing.T) {
	ctx := context.Background()
	iss := newFakeIssuer(t)
	nodeTok := strings.Repeat("n", 40)
	adminTok := strings.Repeat("a", 40)
	mk1, mk2 := masterKey(), masterKey()
	vars := func(active, revoked string) map[string]string {
		return map[string]string{"ACTIVE": active, "MK1": mk1, "MK2": mk2, "NODE1_TOKEN": nodeTok, "ADMIN_TOKEN": adminTok, "REVOKED": revoked}
	}
	e := newEnv(t, iss, cfgYAML, vars("k1", "[]"))

	oidcClient := func(sub string) *client.Client {
		return client.New(e.url, client.StaticToken(iss.token(t, sub, audience)))
	}
	appA := oidcClient("system:serviceaccount:app:a")
	appB := oidcClient("system:serviceaccount:app:b")
	caSA := oidcClient("system:serviceaccount:certs:issuer")
	node := client.New(e.url, client.StaticToken(nodeTok))
	admin := client.New(e.url, client.StaticToken(adminTok))

	t.Run("auth", func(t *testing.T) {
		who, err := appA.WhoAmI(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if who.GetPrincipal() != "oidc:"+iss.srv.URL+"#system:serviceaccount:app:a" || !who.GetSelfService() || who.GetAdmin() {
			t.Fatalf("whoami = %v", who)
		}
		for name, c := range map[string]*client.Client{
			"wrong audience": client.New(e.url, client.StaticToken(iss.token(t, "system:serviceaccount:app:a", "https://other"))),
			"unknown token":  client.New(e.url, client.StaticToken(strings.Repeat("z", 40))),
			"other issuer":   client.New(e.url, client.StaticToken(newFakeIssuer(t).token(t, "x", audience))),
		} {
			if _, err := c.WhoAmI(ctx); code(err) != connect.CodeUnauthenticated {
				t.Errorf("%s: want unauthenticated, got %v", name, err)
			}
		}
	})

	t.Run("self-service signing key", func(t *testing.T) {
		h, info, err := appA.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P384_SHA384, "")
		if err != nil {
			t.Fatal(err)
		}
		if info.GetOwner() == "" || info.GetPolicy() != "" {
			t.Fatalf("binding: %v", info)
		}
		s, err := appA.Signer(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		d := sha512.Sum384([]byte("msg"))
		sig, err := s.Sign(nil, d[:], crypto.SHA384)
		if err != nil {
			t.Fatal(err)
		}
		if !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), d[:], sig) {
			t.Fatal("bad signature")
		}
		// Wrong hash rejected client-side.
		if _, err := s.Sign(nil, d[:32], crypto.SHA256); err == nil {
			t.Fatal("want hash mismatch error")
		}
		// nil opts is an error, not a panic.
		if _, err := s.Sign(nil, d[:], nil); err == nil {
			t.Fatal("want error for nil opts on ECDSA")
		}
		// Another workload can't use it, even with the handle.
		if _, err := appB.Signer(ctx, h); code(err) != connect.CodePermissionDenied {
			t.Fatalf("appB: want permission denied, got %v", err)
		}
		// Static token principals aren't self-service.
		if _, _, err := node.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_AES_256_GCM, ""); code(err) != connect.CodePermissionDenied {
			t.Fatalf("node self-service: %v", err)
		}
	})

	t.Run("policy-bound CA key used via x509", func(t *testing.T) {
		if _, _, err := appA.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P256_SHA256, "ca"); code(err) != connect.CodePermissionDenied {
			t.Fatalf("non-admin policy create: %v", err)
		}
		h, _, err := admin.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_EC_SIGN_P256_SHA256, "ca")
		if err != nil {
			t.Fatal(err)
		}
		// Admin can't use the key.
		if _, err := admin.Signer(ctx, h); code(err) != connect.CodePermissionDenied {
			t.Fatalf("admin use: %v", err)
		}
		s, err := caSA.Signer(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, s.Public(), s)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		if err := cert.CheckSignatureFrom(cert); err != nil {
			t.Fatal(err)
		}
	})

	var aesHandle string
	var ct []byte
	t.Run("static token encrypt/decrypt", func(t *testing.T) {
		var err error
		aesHandle, _, err = admin.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_AES_256_GCM, "apiserver")
		if err != nil {
			t.Fatal(err)
		}
		ct, err = node.Encrypt(ctx, aesHandle, []byte("dek"), []byte("ad"))
		if err != nil {
			t.Fatal(err)
		}
		pt, err := node.Decrypt(ctx, aesHandle, ct, []byte("ad"))
		if err != nil || string(pt) != "dek" {
			t.Fatalf("decrypt: %q %v", pt, err)
		}
		if _, err := node.Decrypt(ctx, aesHandle, ct, []byte("nope")); code(err) != connect.CodeInvalidArgument {
			t.Fatalf("wrong ad: %v", err)
		}
		// Policy doesn't grant sign.
		if _, err := node.API().Sign(ctx, &flykmsv1.SignRequest{Handle: aesHandle, Input: &flykmsv1.SignRequest_Data{Data: []byte("x")}}); code(err) != connect.CodePermissionDenied {
			t.Fatalf("sign via apiserver policy: %v", err)
		}
		if _, err := node.Decrypt(ctx, "fk1.garbage.garbage", ct, nil); code(err) != connect.CodeInvalidArgument {
			t.Fatalf("garbage handle: %v", err)
		}
	})

	t.Run("ml-dsa", func(t *testing.T) {
		h, _, err := admin.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_ML_DSA_65, "ca")
		if err != nil {
			t.Fatal(err)
		}
		s, err := caSA.Signer(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		pub := s.Public().(*mldsa.PublicKey)

		// x509 drives the pure-mode path.
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pq CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, s)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		if err := cert.CheckSignatureFrom(cert); err != nil {
			t.Fatal(err)
		}

		msg := []byte("message")
		sig, err := s.Sign(nil, msg, &mldsa.Options{Context: "app-v1"})
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: "app-v1"}); err != nil {
			t.Fatalf("context: %v", err)
		}

		mu, err := client.MLDSAMu(pub, msg, "app-v1")
		if err != nil {
			t.Fatal(err)
		}
		sig, err = s.Sign(nil, mu, crypto.MLDSAMu)
		if err != nil {
			t.Fatal(err)
		}
		if err := mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: "app-v1"}); err != nil {
			t.Fatalf("external mu: %v", err)
		}
		if _, err := s.Sign(nil, msg, crypto.SHA256); err == nil {
			t.Fatal("want error for SHA-256 opts on ML-DSA")
		}
	})

	t.Run("rsa-pss options", func(t *testing.T) {
		h, _, err := appA.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_RSA_SIGN_PSS_3072_SHA256, "")
		if err != nil {
			t.Fatal(err)
		}
		s, err := appA.Signer(ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		d := sha256.Sum256([]byte("msg"))
		for _, salt := range []int{rsa.PSSSaltLengthEqualsHash, 32} {
			sig, err := s.Sign(nil, d[:], &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: salt})
			if err != nil {
				t.Fatalf("salt %d: %v", salt, err)
			}
			if err := rsa.VerifyPSS(s.Public().(*rsa.PublicKey), crypto.SHA256, d[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
				t.Fatalf("salt %d verify: %v", salt, err)
			}
		}
		for _, opts := range []crypto.SignerOpts{
			&rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthAuto},
			&rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: 20},
			(*rsa.PSSOptions)(nil),
			crypto.SHA256,
		} {
			if _, err := s.Sign(nil, d[:], opts); err == nil {
				t.Errorf("opts %#v: want error", opts)
			}
		}
	})

	t.Run("hmac", func(t *testing.T) {
		h, _, err := appA.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_HMAC_SHA256, "")
		if err != nil {
			t.Fatal(err)
		}
		mac, err := appA.MAC(ctx, h, []byte("data"))
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := appA.VerifyMAC(ctx, h, []byte("data"), mac); err != nil || !ok {
			t.Fatalf("verify: %v %v", ok, err)
		}
	})

	t.Run("rotation and rewrap", func(t *testing.T) {
		e2 := newEnv(t, iss, cfgYAML, vars("k2", "[]"))
		node2 := client.New(e2.url, client.StaticToken(nodeTok))
		admin2 := client.New(e2.url, client.StaticToken(adminTok))
		// Old handle still works after rotation.
		if _, err := node2.Decrypt(ctx, aesHandle, ct, []byte("ad")); err != nil {
			t.Fatal(err)
		}
		if _, err := node2.Rewrap(ctx, aesHandle); code(err) != connect.CodePermissionDenied {
			t.Fatalf("non-admin rewrap: %v", err)
		}
		nh, err := admin2.Rewrap(ctx, aesHandle)
		if err != nil {
			t.Fatal(err)
		}
		if nh == aesHandle {
			t.Fatal("rewrap returned same handle")
		}
		pt, err := node2.Decrypt(ctx, nh, ct, []byte("ad"))
		if err != nil || string(pt) != "dek" {
			t.Fatalf("decrypt with rewrapped handle: %v", err)
		}

	})

	t.Run("revocation", func(t *testing.T) {
		h, ki, err := admin.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_AES_256_GCM, "apiserver")
		if err != nil {
			t.Fatal(err)
		}
		e3 := newEnv(t, iss, cfgYAML, vars("k1", "["+ki.GetKeyId()+"]"))
		node3 := client.New(e3.url, client.StaticToken(nodeTok))
		if _, err := node3.Encrypt(ctx, h, []byte("x"), nil); code(err) != connect.CodePermissionDenied {
			t.Fatalf("revoked: %v", err)
		}
		if _, err := node3.Encrypt(ctx, aesHandle, []byte("x"), nil); err != nil {
			t.Fatalf("unrevoked key: %v", err)
		}
	})
}

func TestAuditLog(t *testing.T) {
	ctx := context.Background()
	iss := newFakeIssuer(t)
	adminTok := strings.Repeat("a", 40)
	var logs strings.Builder
	e := newEnvLog(t, iss, cfgYAML, map[string]string{
		"ACTIVE": "k1", "MK1": masterKey(), "MK2": masterKey(),
		"NODE1_TOKEN": strings.Repeat("n", 40), "ADMIN_TOKEN": adminTok, "REVOKED": "[]",
	}, &logs)

	admin := client.New(e.url, client.StaticToken(adminTok))
	_, ki, err := admin.CreateKey(ctx, flykmsv1.Algorithm_ALGORITHM_AES_256_GCM, "apiserver")
	if err != nil {
		t.Fatal(err)
	}
	bad := client.New(e.url, client.StaticToken(strings.Repeat("z", 40)))
	_, _ = bad.WhoAmI(ctx)

	type entry map[string]any
	var entries []entry
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var m entry
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "audit" {
			entries = append(entries, m)
		}
	}
	find := func(op string) entry {
		for _, m := range entries {
			if m["op"] == op {
				return m
			}
		}
		t.Fatalf("no audit entry for %s in:\n%s", op, logs.String())
		return nil
	}
	c := find("create")
	for k, want := range map[string]any{
		"principal": "token:admin", "key_id": ki.GetKeyId(), "policy": "apiserver",
		"result": "ok", "procedure": "/flykms.v1.KMSService/CreateKey", "master_key_id": "k1",
	} {
		if c[k] != want {
			t.Errorf("create %s = %v, want %v", k, c[k], want)
		}
	}
	if c["client_ip"] == "" || c["client_ip"] == nil {
		t.Error("create has no client_ip")
	}
	a := find("authenticate")
	if a["result"] != "unauthenticated" || a["procedure"] != "/flykms.v1.KMSService/WhoAmI" {
		t.Errorf("authenticate entry = %v", a)
	}
}

// TestIssuerKeyRotation covers kube1 moving its service account signer from
// ES256 to a new ES384 key after flykms started: tokens signed with the new
// key must verify without a restart.
func TestIssuerKeyRotation(t *testing.T) {
	ctx := context.Background()
	iss := newFakeIssuer(t)
	e := newEnv(t, iss, cfgYAML, map[string]string{
		"ACTIVE": "k1", "MK1": masterKey(), "MK2": masterKey(),
		"NODE1_TOKEN": strings.Repeat("n", 40), "ADMIN_TOKEN": strings.Repeat("a", 40), "REVOKED": "[]",
	})
	sub := "system:serviceaccount:app:a"
	// Prime discovery with only the ES256 key.
	if _, err := client.New(e.url, client.StaticToken(iss.token(t, sub, audience))).WhoAmI(ctx); err != nil {
		t.Fatal(err)
	}

	k384 := iss.addKey(jose.ES384, elliptic.P384())
	now := time.Now()
	tok := iss.sign(t, k384, jwt.Claims{
		Issuer: iss.srv.URL, Subject: sub, Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour)),
	})
	who, err := client.New(e.url, client.StaticToken(tok)).WhoAmI(ctx)
	if err != nil {
		t.Fatalf("ES384 token after rotation: %v", err)
	}
	if !strings.HasSuffix(who.GetPrincipal(), "#"+sub) {
		t.Fatalf("principal = %s", who.GetPrincipal())
	}
}

func TestOIDCClaimValidation(t *testing.T) {
	ctx := context.Background()
	iss := newFakeIssuer(t)
	e := newEnv(t, iss, cfgYAML, map[string]string{
		"ACTIVE": "k1", "MK1": masterKey(), "MK2": masterKey(),
		"NODE1_TOKEN": strings.Repeat("n", 40), "ADMIN_TOKEN": strings.Repeat("a", 40), "REVOKED": "[]",
	})
	iss.mu.Lock()
	k := iss.keys[0]
	iss.mu.Unlock()
	now := time.Now()
	base := jwt.Claims{Issuer: iss.srv.URL, Subject: "system:serviceaccount:app:a", Audience: jwt.Audience{audience}, IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Hour))}
	for name, mod := range map[string]func(*jwt.Claims){
		"expired":        func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(now.Add(-5 * time.Minute)) },
		"not yet valid":  func(c *jwt.Claims) { c.NotBefore = jwt.NewNumericDate(now.Add(5 * time.Minute)) },
		"no expiry":      func(c *jwt.Claims) { c.Expiry = nil },
		"no subject":     func(c *jwt.Claims) { c.Subject = "" },
		"wrong audience": func(c *jwt.Claims) { c.Audience = jwt.Audience{"https://other"} },
	} {
		c := base
		mod(&c)
		if _, err := client.New(e.url, client.StaticToken(iss.sign(t, k, c))).WhoAmI(ctx); code(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: want unauthenticated, got %v", name, err)
		}
	}
	// Within the clock skew is fine.
	c := base
	c.NotBefore = jwt.NewNumericDate(now.Add(20 * time.Second))
	if _, err := client.New(e.url, client.StaticToken(iss.sign(t, k, c))).WhoAmI(ctx); err != nil {
		t.Errorf("nbf within skew: %v", err)
	}
}
