// Package flysecrets calls the Fly.io Machines API secretkeys encrypt/decrypt
// endpoints from inside a Machine, via the /.fly/api socket. These only work
// from a Machine of the app; key material never leaves Fly.
package flysecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// StatusError is a non-200 response from the API.
type StatusError struct {
	Key, Op string
	Code    int
	Body    string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("fly secretkeys %s %s: status %d: %s", e.Key, e.Op, e.Code, e.Body)
}

// Temporary reports whether the request may succeed if retried: server
// errors and rate limiting. Client errors (unknown key, wrong associated
// data, forbidden) are permanent.
func (e *StatusError) Temporary() bool {
	return e.Code >= 500 || e.Code == http.StatusTooManyRequests
}

// IsTemporary reports whether err from this package is worth retrying:
// transport failures and temporary API statuses.
func IsTemporary(err error) bool {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Temporary()
	}
	return err != nil
}

// socketPath is the machine API socket; a variable for tests.
var socketPath = "/.fly/api"

type Client struct {
	app string
	hc  *http.Client
}

// New returns a client for the current app (from $FLY_APP_NAME).
func New() (*Client, error) {
	app := os.Getenv("FLY_APP_NAME")
	if app == "" {
		return nil, fmt.Errorf("FLY_APP_NAME is not set; not running on a Fly Machine?")
	}
	return &Client{
		app: app,
		hc: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", socketPath)
				},
			},
		},
	}, nil
}

// Encrypt encrypts plaintext with the named secret key.
func (c *Client) Encrypt(ctx context.Context, key string, plaintext, ad []byte) ([]byte, error) {
	var res struct {
		Ciphertext []byte `json:"ciphertext"`
	}
	err := c.call(ctx, key, "encrypt", map[string][]byte{"plaintext": plaintext, "associated_data": ad}, &res)
	return res.Ciphertext, err
}

// Decrypt decrypts ciphertext with the named secret key.
func (c *Client) Decrypt(ctx context.Context, key string, ciphertext, ad []byte) ([]byte, error) {
	var res struct {
		Plaintext []byte `json:"plaintext"`
	}
	err := c.call(ctx, key, "decrypt", map[string][]byte{"ciphertext": ciphertext, "associated_data": ad}, &res)
	return res.Plaintext, err
}

// call posts body (byte slices are JSON-encoded as base64, as the API wants).
func (c *Client) call(ctx context.Context, key, op string, body map[string][]byte, res any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	u := "http://localhost/v1/apps/" + url.PathEscape(c.app) + "/secretkeys/" + url.PathEscape(key) + "/" + op
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("fly secretkeys %s: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &StatusError{Key: key, Op: op, Code: resp.StatusCode, Body: strings.TrimSpace(string(rb))}
	}
	if err := json.Unmarshal(rb, res); err != nil {
		return fmt.Errorf("fly secretkeys %s: decoding response: %w", op, err)
	}
	return nil
}
