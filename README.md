# flykms

A small, stateless key service with TPM-style handles, built to run on Fly.io.

Workloads authenticate with OIDC tokens (for example Kubernetes projected service account tokens) or static bearer tokens. They create keys and get back opaque **handles**, then pass a handle plus their credentials to sign, encrypt or MAC. Key material never leaves the service in plaintext, and the service keeps no state: callers store their own handles.

## How it works

- **Handles.** `CreateKey` returns `fk1.<header>.<sealed>`. The key material is sealed with AES-256-GCM under a master key. The header carries the master key ID, key ID, algorithm, created time and binding, and is bound in as associated data, so it can't be changed without invalidating the handle.
- **Binding.** A key is bound either to the caller that created it (self-service) or to a named policy in the config. Policies list members and the operations they get: `public`, `sign`, `verify`, `encrypt`, `decrypt`. Membership and revocation (`revoked_keys`) are config changes, so handles never need re-wrapping. Never reuse a policy name: existing handles follow the name.
- **Auth.** Every call sends `Authorization: Bearer <token>`. That's either an OIDC ID token from a trusted issuer with the configured `audience`, or a named static token, which the config stores as a raw value or a SHA-256 hash. Admins can create policy-bound keys and rewrap handles, but can't use keys.
- **Master key.** Either a raw key from a secret, or `fly:<SECRET_KEY>:<ciphertext>`: wrapped by a [Fly secret key](https://docs.fly.io/api/machines) and unwrapped through `/.fly/api` at boot. The wrapped form can only be unwrapped on a Machine of the app, so it's safe to commit. Fly keys can't be exported, so keep an offline escrow copy of the raw key. All other crypto is done by flykms itself; Fly is used only for that one unwrap at boot.
- **API.** Connect RPC, defined in [`proto/flykms/v1/kms.proto`](proto/flykms/v1/kms.proto). Unary calls work over HTTP/1.1, so `curl` with JSON works.

## Algorithms

| Algorithm | Operations |
|---|---|
| ECDSA P-256 / P-384 | Sign (digest or data; ASN.1 DER signatures), GetPublicKey |
| RSA PKCS#1 v1.5 2048/3072/4096, RSA-PSS 3072 | Sign, GetPublicKey |
| Ed25519 | Sign (message), GetPublicKey |
| ML-DSA-44 / 65 / 87 | Sign (message with optional context, or 64-byte external μ), GetPublicKey |
| AES-256-GCM | Encrypt, Decrypt (with associated data) |
| HMAC-SHA256 | MAC (`sign`), VerifyMAC (`verify`) |

Public keys are PKIX DER.

## Client

`lds.li/flykms/client` is a separate Go module. It contains the generated API, a [`crypto.Signer`](client/signer.go) for any asymmetric handle, and token sources: static, file (re-read, for projected tokens) and Fly machine OIDC.

```go
c := client.New("https://flykms.example.com", client.FileToken("/var/run/flykms/token", 0))
signer, err := c.Signer(ctx, handle) // use with crypto/x509, JOSE, etc.
```

In Kubernetes, mount a projected token with the service's audience:

```yaml
volumes:
  - name: flykms-token
    projected:
      sources:
        - serviceAccountToken:
            audience: https://flykms.example.com
            expirationSeconds: 600
            path: token
```

## Running it

```sh
flykms gen-master-key   # base64 master key
flykms gen-token        # static token + sha256
flykms serve -config flykms.yaml
```

See [`flykms.example.yaml`](flykms.example.yaml) for the config. Values may use `${ENV}`, which is resolved from the environment and must be set. Substituted values are always strings.

### On Fly

1. Copy `fly.example.toml` to `fly.toml` and `flykms.example.yaml` to `flykms.yaml`. Both are gitignored, and `fly.toml` ships `flykms.yaml` into the Machine with `[[files]]`.
2. `fly apps create <app>`, set the secrets your config references, then `fly deploy`.
3. To wrap the master key with a Fly secret key:
   1. Generate the secret key: `POST https://api.machines.dev/v1/apps/<app>/secretkeys/FLYKMS_MASTER/generate` with `{"type":"xaes256gcm"}` and your Fly token.
   2. Run `fly ssh console -C "/flykms fly-wrap-master -id k1 -env FLYKMS_MASTER_KEY_K1"`.
   3. Put the printed value in the config, unset the plain secret, and redeploy.

The Machine is stateless and suspends when idle.

### Rotating the master key

1. Add the new key to `master_keys.keys` and make it `active`.
2. Call `Rewrap` as an admin on every stored handle.
3. Remove the old key.

## Development

| Path | |
|---|---|
| `cmd/flykms` | `serve`, `gen-master-key`, `gen-token`, `fly-wrap-master` |
| `internal/config` | YAML config with `${ENV}` substitution and validation |
| `internal/auth` | Bearer token → principal (OIDC via go-oidc, static tokens) |
| `internal/policy` | Authorization |
| `internal/keys` | Handle sealing and the crypto |
| `internal/flysecrets` | Fly secretkeys client (`/.fly/api`) |
| `internal/server` | Connect handlers and wiring |
| `client/` | Client module |

```sh
go test ./... && (cd client && go vet ./...)
./generate.sh   # regenerate protobuf/connect code
```

## Licence

BSD 3-Clause; see [LICENSE](LICENSE).
