// Package auth resolves bearer tokens to principals.
package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"lds.li/oauth2ext/jwt"
	"lds.li/oauth2ext/provider"

	"lds.li/flykms/internal/config"
)

// ErrUnauthenticated is returned for any token that cannot be verified.
var ErrUnauthenticated = errors.New("unauthenticated")

type Kind int

const (
	KindToken Kind = iota + 1
	KindOIDC
)

// Principal is an authenticated caller.
type Principal struct {
	Kind Kind
	// TokenName is set for KindToken.
	TokenName string
	// Issuer, Subject and Claims are set for KindOIDC.
	Issuer  string
	Subject string
	Claims  map[string]any
}

// String returns the canonical principal string, used for key ownership:
// "token:<name>" or "oidc:<issuer>#<subject>". OIDC issuers cannot contain a
// fragment, so the first "#" is unambiguous.
func (p *Principal) String() string {
	switch p.Kind {
	case KindToken:
		return "token:" + p.TokenName
	case KindOIDC:
		return "oidc:" + p.Issuer + "#" + p.Subject
	}
	return "invalid"
}

type principalKey struct{}

func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func PrincipalFrom(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(*Principal)
	return p, ok
}

// Authenticator verifies static tokens and OIDC-issued JWTs.
type Authenticator struct {
	log      *slog.Logger
	tokens   map[[32]byte]string
	audience string
	issuers  map[string]*issuer
}

func New(ctx context.Context, log *slog.Logger, cfg *config.Config) (*Authenticator, error) {
	a := &Authenticator{
		log:      log,
		tokens:   map[[32]byte]string{},
		audience: cfg.Audience,
		issuers:  map[string]*issuer{},
	}
	for _, t := range cfg.Tokens {
		d, err := t.Digest()
		if err != nil {
			return nil, fmt.Errorf("token %s: %w", t.Name, err)
		}
		a.tokens[d] = t.Name
	}
	for _, ic := range cfg.Issuers {
		algs := DefaultAlgorithms
		if len(ic.Algorithms) > 0 {
			algs = nil
			for _, alg := range ic.Algorithms {
				algs = append(algs, jwt.Algorithm(alg))
			}
		}
		iss := &issuer{
			url: ic.URL,
			log: log,
			policy: jwt.ValidationPolicy{
				ExpectedAudiences: []string{cfg.Audience},
				AllowedAlgorithms: algs,
				// The audience is pinned to this service, so typ adds nothing;
				// Kubernetes service account tokens don't set it.
				Type:      jwt.TypeAny,
				ClockSkew: jwt.DefaultClockSkew,
			},
		}
		a.issuers[ic.URL] = iss
		// Warm discovery in the background; failures are retried on demand
		// so an issuer being down at boot doesn't block startup.
		go func() { _, _ = iss.provider(ctx) }()
	}
	return a, nil
}

// DefaultAlgorithms are the JWS algorithms accepted from an issuer unless its
// config lists its own. The allowlist is ours, not taken from the issuer's
// discovery document, so an issuer adding an algorithm (e.g. a signing key
// rotation from ES256 to ES384) doesn't need a restart here.
var DefaultAlgorithms = []jwt.Algorithm{
	jwt.RS256, jwt.RS384, jwt.RS512,
	jwt.PS256, jwt.PS384, jwt.PS512,
	jwt.ES256, jwt.ES384, jwt.ES512,
	jwt.EdDSA,
}

// Authenticate resolves the value of an Authorization header to a principal.
func (a *Authenticator) Authenticate(ctx context.Context, authz string) (*Principal, error) {
	scheme, tok, ok := strings.Cut(authz, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
		return nil, fmt.Errorf("%w: missing bearer token", ErrUnauthenticated)
	}
	tok = strings.TrimSpace(tok)

	if strings.Count(tok, ".") == 2 {
		return a.authenticateOIDC(ctx, tok)
	}
	// Static tokens are high-entropy, so looking them up by digest leaks
	// nothing useful through timing.
	if name, ok := a.tokens[sha256.Sum256([]byte(tok))]; ok {
		return &Principal{Kind: KindToken, TokenName: name}, nil
	}
	return nil, fmt.Errorf("%w: unknown token", ErrUnauthenticated)
}

func (a *Authenticator) authenticateOIDC(ctx context.Context, tok string) (*Principal, error) {
	issURL, err := unverifiedIssuer(tok)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	iss, ok := a.issuers[issURL]
	if !ok {
		return nil, fmt.Errorf("%w: untrusted issuer %q", ErrUnauthenticated, issURL)
	}
	vt, err := iss.verify(ctx, tok)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	sub, err := vt.Subject()
	if err != nil || sub == "" {
		return nil, fmt.Errorf("%w: token has no subject", ErrUnauthenticated)
	}
	payload, err := vt.Payload()
	if err != nil {
		return nil, fmt.Errorf("%w: reading claims: %v", ErrUnauthenticated, err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: decoding claims: %v", ErrUnauthenticated, err)
	}
	return &Principal{Kind: KindOIDC, Issuer: issURL, Subject: sub, Claims: claims}, nil
}

func unverifiedIssuer(tok string) (string, error) {
	parts := strings.Split(tok, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("malformed JWT payload")
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &c); err != nil || c.Iss == "" {
		return "", fmt.Errorf("JWT has no issuer")
	}
	return c.Iss, nil
}

// issuer verifies tokens from one OIDC issuer. Discovery happens lazily and
// is retried at most every retryEvery; after that the provider refreshes
// metadata and keys itself, following the issuer's HTTP caching headers.
type issuer struct {
	url    string
	log    *slog.Logger
	policy jwt.ValidationPolicy

	mu           sync.Mutex
	p            *provider.Provider
	lastAttempt  time.Time
	lastErr      error
	lastForceKey time.Time
}

const (
	retryEvery = 10 * time.Second
	// forceRefreshEvery limits forced key refreshes triggered by tokens
	// signed with a key we don't know.
	forceRefreshEvery = 30 * time.Second
)

func (i *issuer) provider(ctx context.Context) (*provider.Provider, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.p != nil {
		return i.p, nil
	}
	if time.Since(i.lastAttempt) < retryEvery && i.lastErr != nil {
		return nil, i.lastErr
	}
	i.lastAttempt = time.Now()
	p, err := provider.DiscoverOIDCProvider(ctx, i.url, provider.DiscoveryConfig{RequestTimeout: 10 * time.Second})
	if err != nil {
		i.lastErr = err
		i.log.Warn("oidc discovery failed", "issuer", i.url, "err", err)
		return nil, err
	}
	i.p, i.lastErr = p, nil
	i.log.Info("oidc issuer ready", "issuer", i.url)
	return p, nil
}

// verify checks tok. If no key matches (the issuer may have just rotated),
// keys are refreshed once and verification retried, at most every
// forceRefreshEvery.
func (i *issuer) verify(ctx context.Context, tok string) (*jwt.VerifiedJWT, error) {
	p, err := i.provider(ctx)
	if err != nil {
		return nil, fmt.Errorf("issuer %s unavailable: %w", i.url, err)
	}
	vt, err := i.verifyWith(ctx, p, tok)
	if err == nil || !isKeyError(err) || !i.mayForceRefresh() {
		return vt, err
	}
	if rerr := p.Refresh(ctx); rerr != nil {
		i.log.Warn("oidc key refresh failed", "issuer", i.url, "err", rerr)
		return nil, err
	}
	i.log.Info("refreshed oidc keys after unknown key", "issuer", i.url)
	return i.verifyWith(ctx, p, tok)
}

func (i *issuer) verifyWith(ctx context.Context, p *provider.Provider, tok string) (*jwt.VerifiedJWT, error) {
	v, err := p.Verifier(ctx, i.policy)
	if err != nil {
		return nil, err
	}
	vt, err := v.Verify(tok)
	if err != nil {
		// Include the detailed reason for logs; callers only ever see
		// "unauthenticated".
		if ve, ok := errors.AsType[*jwt.VerificationError](err); ok {
			return nil, fmt.Errorf("%w (%s)", err, ve.Details())
		}
		return nil, err
	}
	return vt, nil
}

func isKeyError(err error) bool {
	ve, ok := errors.AsType[*jwt.VerificationError](err)
	return ok && ve.Code() == jwt.VerificationErrorCodeKey
}

func (i *issuer) mayForceRefresh() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if time.Since(i.lastForceKey) < forceRefreshEvery {
		return false
	}
	i.lastForceKey = time.Now()
	return true
}
