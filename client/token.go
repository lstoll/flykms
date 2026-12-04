package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// TokenSource supplies the bearer token sent with each call.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// TokenSourceFunc adapts a function to a TokenSource.
type TokenSourceFunc func(ctx context.Context) (string, error)

func (f TokenSourceFunc) Token(ctx context.Context) (string, error) { return f(ctx) }

// StaticToken returns a TokenSource that always returns tok, e.g. a static
// service token from the server config.
func StaticToken(tok string) TokenSource {
	return TokenSourceFunc(func(context.Context) (string, error) { return tok, nil })
}

// FileToken returns a TokenSource that reads the token from path, e.g. a
// Kubernetes projected service account token. The file is re-read at most
// once every refresh interval (default 30s if zero), so rotated tokens are
// picked up.
func FileToken(path string, refresh time.Duration) TokenSource {
	if refresh <= 0 {
		refresh = 30 * time.Second
	}
	ft := &fileToken{path: path, refresh: refresh}
	return ft
}

type fileToken struct {
	path    string
	refresh time.Duration

	mu     sync.Mutex
	tok    string
	readAt time.Time
}

func (f *fileToken) Token(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tok != "" && time.Since(f.readAt) < f.refresh {
		return f.tok, nil
	}
	b, err := os.ReadFile(f.path)
	if err != nil {
		return "", fmt.Errorf("reading token file: %w", err)
	}
	f.tok = strings.TrimSpace(string(b))
	f.readAt = time.Now()
	return f.tok, nil
}

// FlyOIDCToken returns a TokenSource that mints Fly.io machine OIDC tokens for
// audience via the machine API socket (/.fly/api). Tokens are cached until
// shortly before they expire. Only works on a Fly machine.
func FlyOIDCToken(audience string) TokenSource {
	return &flyOIDC{
		audience: audience,
		hc: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", "/.fly/api")
				},
			},
		},
	}
}

type flyOIDC struct {
	audience string
	hc       *http.Client

	mu  sync.Mutex
	tok string
	exp time.Time
}

func (f *flyOIDC) Token(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.tok != "" && time.Until(f.exp) > time.Minute {
		return f.tok, nil
	}
	body, _ := json.Marshal(map[string]string{"aud": f.audience})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/tokens/oidc", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("requesting fly oidc token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fly oidc token: status %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	tok := strings.TrimSpace(string(b))
	exp, err := jwtExpiry(tok)
	if err != nil {
		return "", fmt.Errorf("fly oidc token: %w", err)
	}
	f.tok, f.exp = tok, exp
	return tok, nil
}

// jwtExpiry reads the exp claim without verifying the token; it is only used
// for cache lifetime.
func jwtExpiry(tok string) (time.Time, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}, fmt.Errorf("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, fmt.Errorf("decoding JWT payload: %w", err)
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &c); err != nil {
		return time.Time{}, fmt.Errorf("parsing JWT payload: %w", err)
	}
	if c.Exp == 0 {
		return time.Time{}, fmt.Errorf("JWT has no exp")
	}
	return time.Unix(c.Exp, 0), nil
}
