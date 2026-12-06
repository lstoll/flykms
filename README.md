# flykms

flykms is a small key service that works a bit like a TPM. You ask it to create a key and get back a handle. Later you pass that handle with your credentials to sign, encrypt or MAC something. Private key material never leaves the service in plaintext, and the service keeps no state, so it runs happily on a single Fly.io machine that suspends when idle.

Callers authenticate with OIDC ID tokens from issuers you trust, such as Kubernetes projected service account tokens or Fly machine tokens, or with static bearer tokens for things that have no OIDC identity.

## Handles

A handle looks like `fk1.<header>.<sealed>`. The sealed part is the key material, encrypted with AES-256-GCM under the service's master key. The header says which master key sealed it, the key's ID and algorithm, when it was created, and who may use it. The header isn't encrypted, but it's bound to the ciphertext as associated data, so changing anything in it, say to point the key at a different policy, makes the handle fail to open.

Because the service keeps nothing, callers hold their own handles, in a Kubernetes Secret or app config for example. A handle on its own is useless without credentials that its binding allows, but treat handles as sensitive configuration anyway.

## Who can use a key

Every key has a binding, chosen when it's created:

- **Owned by its creator.** Callers listed under `self_service` can create keys for themselves, then use them for anything. The owner is recorded as `oidc:<issuer>#<subject>` or `token:<name>`.
- **Bound to a named policy.** Only admins can create these. A policy lists its members and the operations they get: `public`, `sign`, `verify`, `encrypt` and `decrypt`. Membership is read from the config at request time, so you can add or remove members, or revoke a key by ID in `revoked_keys`, without touching any handles. Never reuse a policy name, because existing handles follow the name.

A policy member is either a static token by name or an OIDC issuer plus subject. The subject matches exactly, or as a plain string prefix if it ends in `*`, so write `system:serviceaccount:app:*` rather than `…:app*`. A member can also require top-level string claims to match exactly, which suits Fly machine tokens (`org_slug`, `app_name`). Nested claims, like the `kubernetes.io` object in Kubernetes tokens, can't be matched yet.

Admins can create policy-bound keys and rewrap handles, but they can't use any keys.

Every call sends its token as `Authorization: Bearer <token>`. OIDC tokens are verified with [`lds.li/oauth2ext`](https://pkg.go.dev/lds.li/oauth2ext). A token must come from a configured issuer, carry the configured `audience`, have a subject and an expiry, and pass `exp`/`nbf`/`iat` checks with a minute of clock skew. The signing algorithm must be on an allowlist we control: every asymmetric JWS algorithm by default, or the issuer's `algorithms` from the config. The issuer's discovery document is never used for that, so an issuer adding an algorithm or rotating keys doesn't need a restart. Keys are refreshed following the issuer's caching headers, and straight away (at most every 30 seconds) when a token arrives signed with a key we haven't seen.

## Master key

The master key is either a raw base64 key, usually injected from a secret with `${ENV}`, or a value of the form `fly:<SECRET_KEY>:<ciphertext>`. The second form is the raw key wrapped by a [Fly secret key](https://docs.fly.io/api/machines), which the service unwraps through `/.fly/api` when it boots. Fly will only do that unwrap for a machine of the same app, so the wrapped value is safe to commit.

Fly secret keys can't be exported, so keep an offline escrow copy of the raw key. If you lose both, every handle is gone.

Fly is used only for that one unwrap at boot. All signing and encryption happens in flykms with its own keys.

## Algorithms

| Algorithm | Operations |
|---|---|
| ECDSA P-256 / P-384 | Sign (digest or data; ASN.1 DER signatures), GetPublicKey |
| RSA PKCS#1 v1.5 2048/3072/4096, RSA-PSS 3072 | Sign, GetPublicKey |
| Ed25519 | Sign (message), GetPublicKey |
| ML-DSA-44 / 65 / 87 | Sign (message with optional context, or 64-byte external μ), GetPublicKey |
| AES-256-GCM | Encrypt, Decrypt (with associated data) |
| HMAC-SHA256 | MAC (`sign`), VerifyMAC (`verify`) |

Public keys are returned as PKIX DER. The API is Connect RPC, defined in [`proto/flykms/v1/kms.proto`](proto/flykms/v1/kms.proto). Unary calls work over HTTP/1.1, so `curl` with JSON works too.

## Threat model

flykms protects key material from anyone who can only read handles, config or logs, and it limits each caller to the keys its binding allows. It does not protect against:

- **Fly itself.** Fly runs the machine and holds the key that unwraps the master key.
- **Anyone who can deploy to the app or `fly ssh` into it.** They can run code that unwraps the master key.
- **RAM snapshots.** When the machine suspends, Fly snapshots its memory, which contains the unwrapped master key. Setting `auto_stop_machines = "stop"` instead discards memory, at the cost of a cold boot and a Fly unwrap on the next request. Since Fly can already unwrap the key, suspend doesn't widen who you trust, but stop keeps fewer copies of the plaintext around.
- **Stolen bearer tokens, until they expire.** Keep projected tokens short (`expirationSeconds: 600`). Static tokens never expire, so rotate them by editing the config.

## Audit logs

Every operation is logged as a JSON line with `"msg":"audit"`. The line includes:

- the operation and procedure, the principal, and the result;
- the client IP (from `Fly-Client-IP`) and Fly request ID;
- for keys, the key ID, algorithm, binding and master key ID;
- for OIDC callers, the token's `jti` and, for Kubernetes tokens, the pod and node.

Failed authentication is logged the same way. Fly only keeps logs for a short time, so ship them somewhere durable, for example with Fly's log shipper, if you need a long-term record. Config changes, like who's in a policy, are audited by wherever you keep the config, such as git.

## Using it from Go

The client is a separate Go module, `lds.li/flykms/client`. It wraps the generated API, provides a [`crypto.Signer`](client/signer.go) for any asymmetric handle, and has token sources for a static token, a token file that's re-read so rotated projected tokens are picked up, and Fly machine OIDC tokens.

```go
c := client.New("https://flykms.example.com", client.FileToken("/var/run/flykms/token", 0))
signer, err := c.Signer(ctx, handle) // works with crypto/x509, JOSE libraries, etc.
```

In Kubernetes, mount a projected service account token with the service's audience:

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
flykms gen-master-key   # prints a base64 master key
flykms gen-token        # prints a static token and its sha256
flykms serve -config flykms.yaml
```

[`flykms.example.yaml`](flykms.example.yaml) is a commented example config. `${ENV}` references are resolved from the environment and must be set. Substituted values are always strings, so they can't change the shape of the YAML.

Images are published to `ghcr.io/lstoll/flykms`. The entrypoint is `/flykms serve`, and the config path comes from `FLYKMS_CONFIG`.

### On Fly

[`fly.example.toml`](fly.example.toml) runs one small machine that suspends when idle, and ships your config into it with `[[files]]`. Copy it and the example config to `fly.toml` and `flykms.yaml`, which are both gitignored. Then run `fly apps create`, set the secrets your config refers to, and `fly deploy`.

To wrap the master key with a Fly secret key, so only the app's machines can unwrap it:

1. Create the secret key with your Fly token: `POST https://api.machines.dev/v1/apps/<app>/secretkeys/FLYKMS_MASTER/generate` with body `{"type":"xaes256gcm"}`.
2. With the raw key set as a secret, run `fly ssh console -C "/flykms fly-wrap-master -id k1 -env FLYKMS_MASTER_KEY_K1"`. The command checks that the wrapped value round-trips, then prints it.
3. Put the printed `fly:…` value in the config, unset the raw secret, and redeploy.

### Rotating the master key

Add the new key to `master_keys.keys` and make it `active`. New handles are sealed with it, and old handles keep working. Then call `Rewrap` as an admin on each stored handle, and remove the old key once nothing uses it.

## Development

```sh
go test ./...
(cd client && go vet ./... && go test ./...)
./generate.sh   # regenerate protobuf and Connect code after editing proto/
```

The server lives in `cmd/flykms` and `internal/`, with one package each for config, auth, policy, keys and handles, the Fly secret keys client, and the Connect server. The client module is in `client/`.

## Licence

BSD 3-Clause; see [LICENSE](LICENSE).
