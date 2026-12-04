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
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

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

// Authenticator verifies static tokens and OIDC ID tokens.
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
		iss := &issuer{url: ic.URL, audience: cfg.Audience, log: log}
		a.issuers[ic.URL] = iss
		// Warm discovery in the background; failures are retried on demand
		// so an issuer being down at boot doesn't block startup.
		go func() { _, _ = iss.verifier(ctx) }()
	}
	return a, nil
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
	v, err := iss.verifier(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: issuer %s unavailable: %v", ErrUnauthenticated, issURL, err)
	}
	idt, err := v.Verify(ctx, tok)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	if idt.Subject == "" {
		return nil, fmt.Errorf("%w: token has no subject", ErrUnauthenticated)
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, fmt.Errorf("%w: decoding claims: %v", ErrUnauthenticated, err)
	}
	return &Principal{Kind: KindOIDC, Issuer: idt.Issuer, Subject: idt.Subject, Claims: claims}, nil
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

// issuer lazily performs OIDC discovery, retrying at most every retryEvery.
type issuer struct {
	url      string
	audience string
	log      *slog.Logger

	mu          sync.Mutex
	v           *oidc.IDTokenVerifier
	lastAttempt time.Time
	lastErr     error
}

const retryEvery = 10 * time.Second

func (i *issuer) verifier(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.v != nil {
		return i.v, nil
	}
	if time.Since(i.lastAttempt) < retryEvery && i.lastErr != nil {
		return nil, i.lastErr
	}
	i.lastAttempt = time.Now()
	// The provider's key set keeps using the context passed here for JWKS
	// refreshes, so it must outlive the request: detach it from
	// cancellation and bound requests with a client timeout instead.
	octx := oidc.ClientContext(context.WithoutCancel(ctx), &http.Client{Timeout: 10 * time.Second})
	p, err := oidc.NewProvider(octx, i.url)
	if err != nil {
		i.lastErr = err
		i.log.Warn("oidc discovery failed", "issuer", i.url, "err", err)
		return nil, err
	}
	i.v = p.Verifier(&oidc.Config{ClientID: i.audience})
	i.lastErr = nil
	i.log.Info("oidc issuer ready", "issuer", i.url)
	return i.v, nil
}
