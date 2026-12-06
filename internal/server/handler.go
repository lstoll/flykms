package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"connectrpc.com/connect/v2/connecthttp"

	"lds.li/flykms/internal/auth"
	"lds.li/flykms/internal/config"
	"lds.li/flykms/internal/flysecrets"
	"lds.li/flykms/internal/keys"
	"lds.li/flykms/internal/policy"
)

// NewHandler builds the full HTTP handler from config.
func NewHandler(ctx context.Context, log *slog.Logger, cfg *config.Config) (http.Handler, error) {
	mk, err := resolveMasterKeys(ctx, log, cfg)
	if err != nil {
		return nil, err
	}
	master, err := keys.NewMaster(cfg.MasterKeys.Active, mk)
	if err != nil {
		return nil, err
	}
	authn, err := auth.New(ctx, log, cfg)
	if err != nil {
		return nil, err
	}
	srv := New(log, authn, master, policy.New(cfg))

	mux := http.NewServeMux()
	connecthttp.Mount(mux, srv.Register(), connecthttp.WithReadMaxBytes(1<<20))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return mux, nil
}

// resolveMasterKeys decodes raw master keys and unwraps Fly-wrapped ones.
// Transient failures (network, 5xx, 429) are retried for a while so a Fly API
// blip at boot doesn't take the service down; permanent ones (unknown secret
// key, wrong associated data, forbidden) fail immediately.
func resolveMasterKeys(ctx context.Context, log *slog.Logger, cfg *config.Config) (map[string][]byte, error) {
	out := map[string][]byte{}
	var fly *flysecrets.Client
	for id, v := range cfg.MasterKeys.Keys {
		mk, err := config.ParseMasterKey(v)
		if err != nil {
			return nil, fmt.Errorf("master key %s: %w", id, err)
		}
		if mk.Raw != nil {
			out[id] = mk.Raw
			continue
		}
		if fly == nil {
			if fly, err = flysecrets.New(); err != nil {
				return nil, fmt.Errorf("master key %s: %w", id, err)
			}
		}
		raw, err := unwrapWithRetry(ctx, log, fly, id, mk)
		if err != nil {
			return nil, fmt.Errorf("master key %s: unwrapping with fly secret key %s: %w", id, mk.FlySecretKey, err)
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("master key %s: unwrapped key is %d bytes, want 32", id, len(raw))
		}
		out[id] = raw
		log.Info("unwrapped master key", "id", id, "fly_secret_key", mk.FlySecretKey)
	}
	return out, nil
}

func unwrapWithRetry(ctx context.Context, log *slog.Logger, fly *flysecrets.Client, id string, mk config.MasterKey) ([]byte, error) {
	deadline := time.Now().Add(2 * time.Minute)
	backoff := time.Second
	for {
		raw, err := fly.Decrypt(ctx, mk.FlySecretKey, mk.FlyCiphertext, config.FlyMasterKeyAD(id))
		if err == nil || !flysecrets.IsTemporary(err) || time.Now().After(deadline) {
			return raw, err
		}
		log.Warn("unwrapping master key failed, retrying", "id", id, "err", err, "backoff", backoff)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 15*time.Second)
	}
}
