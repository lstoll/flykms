// Package client is the Go client for flykms.
//
// Callers authenticate with a [TokenSource] and reference keys by the opaque
// handles returned from [Client.CreateKey]. Handles are not secret on their
// own — they are only usable with credentials the key's binding allows — but
// treat them as sensitive configuration.
package client

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"lds.li/flykms/client/flykmsv1"
	"lds.li/flykms/client/flykmsv1/flykmsv1connect"
)

// Client is a flykms client. It is safe for concurrent use.
type Client struct {
	api flykmsv1connect.KMSServiceClient
}

type options struct {
	httpClient connecthttp.HTTPClient
}

// Option configures a Client.
type Option func(*options)

// WithHTTPClient sets the HTTP client used for calls. The default has a 30s
// timeout.
func WithHTTPClient(hc connecthttp.HTTPClient) Option {
	return func(o *options) { o.httpClient = hc }
}

// New returns a client for the flykms service at baseURL (e.g.
// "https://kms.example.com"), authenticating each call with a token from ts.
func New(baseURL string, ts TokenSource, opts ...Option) *Client {
	o := options{httpClient: &http.Client{Timeout: 30 * time.Second}}
	for _, opt := range opts {
		opt(&o)
	}
	cc := connect.NewClient(
		connecthttp.NewTransport(o.httpClient, baseURL),
		authInterceptor(ts),
	)
	return &Client{api: flykmsv1connect.NewKMSServiceClient(cc)}
}

func authInterceptor(ts TokenSource) connect.ClientInterceptor {
	return func(next connect.ClientFunc) connect.ClientFunc {
		return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
			tok, err := ts.Token(ctx)
			if err != nil {
				return nil, fmt.Errorf("flykms: getting token: %w", err)
			}
			info, ok := connect.CallInfoForClientContext(ctx)
			if !ok {
				return nil, fmt.Errorf("flykms: no call info in context")
			}
			info.RequestHeader().Set("Authorization", "Bearer "+tok)
			return next(ctx, spec)
		}
	}
}

// API returns the underlying generated RPC client, for calls without a
// convenience wrapper.
func (c *Client) API() flykmsv1connect.KMSServiceClient { return c.api }

// CreateKey creates a key. An empty policy binds the key to the caller; a
// named policy requires the caller to be an admin.
func (c *Client) CreateKey(ctx context.Context, alg flykmsv1.Algorithm, policy string) (handle string, info *flykmsv1.KeyInfo, err error) {
	res, err := c.api.CreateKey(ctx, &flykmsv1.CreateKeyRequest{Algorithm: alg, Policy: policy})
	if err != nil {
		return "", nil, err
	}
	return res.GetHandle(), res.GetKey(), nil
}

// KeyInfo returns the metadata and public key for a handle.
func (c *Client) KeyInfo(ctx context.Context, handle string) (*flykmsv1.KeyInfo, error) {
	res, err := c.api.GetPublicKey(ctx, &flykmsv1.GetPublicKeyRequest{Handle: handle})
	if err != nil {
		return nil, err
	}
	return res.GetKey(), nil
}

// Encrypt encrypts plaintext with an AES-256-GCM key.
func (c *Client) Encrypt(ctx context.Context, handle string, plaintext, associatedData []byte) ([]byte, error) {
	res, err := c.api.Encrypt(ctx, &flykmsv1.EncryptRequest{Handle: handle, Plaintext: plaintext, AssociatedData: associatedData})
	if err != nil {
		return nil, err
	}
	return res.GetCiphertext(), nil
}

// Decrypt decrypts ciphertext produced by Encrypt.
func (c *Client) Decrypt(ctx context.Context, handle string, ciphertext, associatedData []byte) ([]byte, error) {
	res, err := c.api.Decrypt(ctx, &flykmsv1.DecryptRequest{Handle: handle, Ciphertext: ciphertext, AssociatedData: associatedData})
	if err != nil {
		return nil, err
	}
	return res.GetPlaintext(), nil
}

// MAC computes an HMAC with an HMAC key.
func (c *Client) MAC(ctx context.Context, handle string, data []byte) ([]byte, error) {
	res, err := c.api.MAC(ctx, &flykmsv1.MACRequest{Handle: handle, Data: data})
	if err != nil {
		return nil, err
	}
	return res.GetMac(), nil
}

// VerifyMAC checks an HMAC. A false result with nil error means the MAC did
// not match.
func (c *Client) VerifyMAC(ctx context.Context, handle string, data, mac []byte) (bool, error) {
	res, err := c.api.VerifyMAC(ctx, &flykmsv1.VerifyMACRequest{Handle: handle, Data: data, Mac: mac})
	if err != nil {
		return false, err
	}
	return res.GetValid(), nil
}

// Rewrap re-seals a handle under the active master key. Requires admin.
func (c *Client) Rewrap(ctx context.Context, handle string) (string, error) {
	res, err := c.api.Rewrap(ctx, &flykmsv1.RewrapRequest{Handle: handle})
	if err != nil {
		return "", err
	}
	return res.GetHandle(), nil
}

// WhoAmI returns the principal the server resolved the caller to.
func (c *Client) WhoAmI(ctx context.Context) (*flykmsv1.WhoAmIResponse, error) {
	return c.api.WhoAmI(ctx, &flykmsv1.WhoAmIRequest{})
}
