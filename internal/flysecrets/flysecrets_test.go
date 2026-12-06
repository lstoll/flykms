package flysecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
)

// fakeAPI "encrypts" by prefixing, and checks associated data round-trips.
func fakeAPI(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/apps/myapp/secretkeys/KEY/encrypt", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Plaintext, AssociatedData []byte `json:"-"`
		}
		var raw map[string][]byte
		_ = json.NewDecoder(r.Body).Decode(&raw)
		req.Plaintext, req.AssociatedData = raw["plaintext"], raw["associated_data"]
		ct := append(append([]byte{byte(len(req.AssociatedData))}, req.AssociatedData...), req.Plaintext...)
		_ = json.NewEncoder(w).Encode(map[string][]byte{"ciphertext": ct})
	})
	mux.HandleFunc("POST /v1/apps/myapp/secretkeys/KEY/decrypt", func(w http.ResponseWriter, r *http.Request) {
		var raw map[string][]byte
		_ = json.NewDecoder(r.Body).Decode(&raw)
		ct, ad := raw["ciphertext"], raw["associated_data"]
		n := int(ct[0])
		if !bytes.Equal(ct[1:1+n], ad) {
			http.Error(w, `{"error":"decryption failed"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string][]byte{"plaintext": ct[1+n:]})
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	old := socketPath
	socketPath = sock
	t.Cleanup(func() { socketPath = old })
}

func TestRoundTrip(t *testing.T) {
	fakeAPI(t)
	t.Setenv("FLY_APP_NAME", "myapp")
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ct, err := c.Encrypt(ctx, "KEY", []byte("secret"), []byte("ad"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := c.Decrypt(ctx, "KEY", ct, []byte("ad"))
	if err != nil || string(pt) != "secret" {
		t.Fatalf("decrypt: %q %v", pt, err)
	}
	if _, err := c.Decrypt(ctx, "KEY", ct, []byte("other")); err == nil {
		t.Fatal("want error for wrong associated data")
	}
	_, err = c.Decrypt(ctx, "KEY", ct, []byte("other"))
	if IsTemporary(err) {
		t.Fatalf("wrong associated data should be permanent: %v", err)
	}
	if _, err := c.Decrypt(ctx, "MISSING", ct, nil); err == nil || IsTemporary(err) {
		t.Fatalf("unknown key should be a permanent error: %v", err)
	}
}

func TestNewRequiresApp(t *testing.T) {
	t.Setenv("FLY_APP_NAME", "")
	if _, err := New(); err == nil {
		t.Fatal("want error without FLY_APP_NAME")
	}
}

func TestIsTemporary(t *testing.T) {
	for code, want := range map[int]bool{400: false, 403: false, 404: false, 429: true, 500: true, 503: true} {
		if got := IsTemporary(&StatusError{Code: code}); got != want {
			t.Errorf("status %d: temporary = %v, want %v", code, got, want)
		}
	}
	if !IsTemporary(errors.New("dial unix /.fly/api: connect: connection refused")) {
		t.Error("transport errors should be temporary")
	}
	if IsTemporary(nil) {
		t.Error("nil is not temporary")
	}
}
