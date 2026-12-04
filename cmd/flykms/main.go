// Command flykms runs the flykms server, and generates secrets for it.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"lds.li/flykms/internal/config"
	"lds.li/flykms/internal/flysecrets"
	"lds.li/flykms/internal/server"
)

const usage = `usage: flykms <command> [flags]

commands:
  serve            run the server (-config, default $FLYKMS_CONFIG or flykms.yaml)
  gen-master-key   print a new base64 master key
  gen-token        print a new static token and its sha256
  fly-wrap-master  on a Fly Machine: wrap a master key with a Fly secret key
                   and print the master_keys value (-id, -secret-key, -env)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "gen-master-key":
		b := make([]byte, 32)
		rand.Read(b)
		fmt.Println(base64.StdEncoding.EncodeToString(b))
	case "fly-wrap-master":
		err = flyWrapMaster(os.Args[2:])
	case "gen-token":
		tok := rand.Text() + rand.Text()
		d := sha256.Sum256([]byte(tok))
		fmt.Printf("token:  %s\nsha256: %s\n", tok, hex.EncodeToString(d[:]))
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "flykms:", err)
		os.Exit(1)
	}
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	defCfg := os.Getenv("FLYKMS_CONFIG")
	if defCfg == "" {
		defCfg = "flykms.yaml"
	}
	cfgPath := fs.String("config", defCfg, "path to config file")
	_ = fs.Parse(args)

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	handler, err := server.NewHandler(ctx, log, cfg)
	if err != nil {
		return err
	}

	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		Protocols:         p,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("listening", "addr", cfg.Listen, "active_master_key", cfg.MasterKeys.Active)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := hs.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// flyWrapMaster wraps a raw master key (from an env var, e.g. the plain Fly
// secret, or stdin) with a Fly secret key, verifies it unwraps, and prints the
// config value. Must run on a Machine of the app.
func flyWrapMaster(args []string) error {
	fs := flag.NewFlagSet("fly-wrap-master", flag.ExitOnError)
	id := fs.String("id", "", "master key ID the wrapped key will be configured under (bound as associated data)")
	sk := fs.String("secret-key", "FLYKMS_MASTER", "Fly secret key (xaes256gcm) to wrap with")
	envName := fs.String("env", "", "env var holding the base64 master key; stdin if unset")
	_ = fs.Parse(args)
	if *id == "" {
		return fmt.Errorf("-id is required")
	}
	var v string
	if *envName != "" {
		var ok bool
		if v, ok = os.LookupEnv(*envName); !ok {
			return fmt.Errorf("%s is not set", *envName)
		}
	} else {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return err
		}
		v = string(b)
	}
	raw, err := config.DecodeMasterKey(v)
	if err != nil {
		return err
	}
	fly, err := flysecrets.New()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ad := config.FlyMasterKeyAD(*id)
	ct, err := fly.Encrypt(ctx, *sk, raw, ad)
	if err != nil {
		return err
	}
	back, err := fly.Decrypt(ctx, *sk, ct, ad)
	if err != nil {
		return fmt.Errorf("verifying: %w", err)
	}
	if !bytes.Equal(back, raw) {
		return fmt.Errorf("verifying: unwrapped key does not match")
	}
	fmt.Printf("fly:%s:%s\n", *sk, base64.StdEncoding.EncodeToString(ct))
	return nil
}
