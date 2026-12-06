// Package config loads the flykms server configuration.
//
// The config is YAML. Scalar values may reference environment variables as
// ${NAME}; this is how secrets (master keys, static tokens) are injected from
// Fly secrets. Referencing an unset variable is an error. A literal "$" can be
// written as "$$". Substitution happens on parsed scalar values, so secret
// contents can never alter the YAML structure.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Op is an operation a policy can grant on keys bound to it.
type Op string

const (
	OpPublic  Op = "public"
	OpSign    Op = "sign"
	OpVerify  Op = "verify"
	OpEncrypt Op = "encrypt"
	OpDecrypt Op = "decrypt"
)

var validOps = map[Op]bool{OpPublic: true, OpSign: true, OpVerify: true, OpEncrypt: true, OpDecrypt: true}

type Config struct {
	// Listen address. Default ":8080".
	Listen string `yaml:"listen"`
	// Audience OIDC tokens must be issued for, e.g. "https://kms.example.com".
	Audience string `yaml:"audience"`

	MasterKeys MasterKeys `yaml:"master_keys"`

	// Issuers are the trusted OIDC issuers.
	Issuers []Issuer `yaml:"issuers"`
	// Tokens are named static bearer tokens.
	Tokens []Token `yaml:"tokens"`

	// Policies are named access policies keys can be bound to.
	Policies map[string]Policy `yaml:"policies"`
	// SelfService principals may create keys bound to themselves.
	SelfService []Member `yaml:"self_service"`
	// Admins may create keys bound to any policy, and rewrap handles. Admin
	// does not grant use of keys.
	Admins []Member `yaml:"admins"`

	// RevokedKeys are hex key IDs that are refused regardless of binding.
	RevokedKeys []string `yaml:"revoked_keys"`
}

type MasterKeys struct {
	// Active is the ID of the key new handles are sealed with.
	Active string `yaml:"active"`
	// Keys maps key ID to either a base64-encoded 32-byte key, or
	// "fly:<SECRET_KEY_NAME>:<base64 ciphertext>" for a key wrapped by a Fly
	// secret key (see `flykms fly-wrap-master`).
	Keys map[string]string `yaml:"keys"`
}

type Issuer struct {
	URL string `yaml:"url"`
	// Algorithms optionally restricts the JWS algorithms accepted from this
	// issuer. Empty accepts every asymmetric algorithm flykms can verify.
	// The issuer's discovery document is never used for this.
	Algorithms []string `yaml:"algorithms"`
}

// SupportedJWTAlgorithms are the values allowed in Issuer.Algorithms.
var SupportedJWTAlgorithms = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512", "EdDSA",
}

type Token struct {
	Name string `yaml:"name"`
	// Exactly one of Token (the raw value, normally via ${ENV}) or SHA256 (hex
	// digest of the raw value) is set.
	Token  string `yaml:"token"`
	SHA256 string `yaml:"sha256"`
}

// Digest returns the SHA-256 of the token value.
func (t Token) Digest() ([32]byte, error) {
	if t.Token != "" {
		return sha256.Sum256([]byte(t.Token)), nil
	}
	var d [32]byte
	b, err := hex.DecodeString(t.SHA256)
	if err != nil || len(b) != 32 {
		return d, fmt.Errorf("sha256 must be 64 hex characters")
	}
	copy(d[:], b)
	return d, nil
}

type Policy struct {
	Members []Member `yaml:"members"`
	Ops     []Op     `yaml:"ops"`
}

// Member matches a principal: either a static token by name, or an OIDC
// subject from an issuer.
type Member struct {
	Token string `yaml:"token"`

	Issuer string `yaml:"issuer"`
	// Subject matches the sub claim exactly, or as a prefix if it ends in "*".
	Subject string `yaml:"subject"`
	// Claims must all be present with exactly these string values.
	Claims map[string]string `yaml:"claims"`
}

// Load reads and validates the config at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b, os.LookupEnv)
}

// Parse parses and validates config bytes, resolving ${NAME} with lookup.
func Parse(b []byte, lookup func(string) (string, bool)) (*Config, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := substNode(&doc, lookup); err != nil {
		return nil, err
	}
	// Round-trip through bytes so we can decode with KnownFields.
	sb, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, fmt.Errorf("re-encoding config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(sb))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decoding config: %w", err)
	}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return &c, nil
}

func substNode(n *yaml.Node, lookup func(string) (string, bool)) error {
	if n.Kind == yaml.ScalarNode {
		v, err := Expand(n.Value, lookup)
		if err != nil {
			return fmt.Errorf("line %d: %w", n.Line, err)
		}
		if v != n.Value {
			n.Value = v
			// Substituted values are always strings; don't let a secret that
			// looks like a number or bool change type.
			n.Tag = "!!str"
			n.Style = yaml.DoubleQuotedStyle
		}
		return nil
	}
	for _, c := range n.Content {
		if err := substNode(c, lookup); err != nil {
			return err
		}
	}
	return nil
}

// Expand replaces ${NAME} in s using lookup. "$$" yields "$"; any other "$"
// is literal.
func Expand(s string, lookup func(string) (string, bool)) (string, error) {
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' || i+1 >= len(s) {
			out.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case '$':
			out.WriteByte('$')
			i++
		case '{':
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				return "", fmt.Errorf("unterminated ${ in %q", s)
			}
			name := s[i+2 : i+2+end]
			if !validEnvName(name) {
				return "", fmt.Errorf("invalid variable name %q", name)
			}
			v, ok := lookup(name)
			if !ok {
				return "", fmt.Errorf("environment variable %s is not set", name)
			}
			out.WriteString(v)
			i += 2 + end
		default:
			out.WriteByte('$')
		}
	}
	return out.String(), nil
}

func validEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// MasterKey is a parsed master_keys entry: either a raw key, or one wrapped
// by a Fly.io secret key that must be unwrapped on a Machine of the app.
type MasterKey struct {
	Raw []byte

	FlySecretKey  string
	FlyCiphertext []byte
}

// FlyMasterKeyAD is the associated data a Fly-wrapped master key is bound to,
// so wrapped keys can't be swapped between IDs.
func FlyMasterKeyAD(id string) []byte {
	return []byte("flykms/master-key/v1\x00" + id)
}

// ParseMasterKey parses a master key value: base64 of 32 raw bytes, or
// "fly:<SECRET_KEY_NAME>:<base64 ciphertext>".
func ParseMasterKey(s string) (MasterKey, error) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, "fly:"); ok {
		name, ct, ok := strings.Cut(rest, ":")
		if !ok || name == "" || ct == "" {
			return MasterKey{}, fmt.Errorf(`fly master key must be "fly:<secret key name>:<base64 ciphertext>"`)
		}
		b, err := base64.StdEncoding.DecodeString(ct)
		if err != nil {
			return MasterKey{}, fmt.Errorf("fly master key ciphertext is not valid base64: %w", err)
		}
		return MasterKey{FlySecretKey: name, FlyCiphertext: b}, nil
	}
	raw, err := DecodeMasterKey(s)
	if err != nil {
		return MasterKey{}, err
	}
	return MasterKey{Raw: raw}, nil
}

// DecodeMasterKey decodes a base64 32-byte master key.
func DecodeMasterKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("not valid base64: %w", err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("must be 32 bytes, got %d", len(b))
	}
	return b, nil
}

func (c *Config) validate() error {
	if c.Audience == "" && len(c.Issuers) > 0 {
		return fmt.Errorf("audience is required when issuers are configured")
	}

	if len(c.MasterKeys.Keys) == 0 {
		return fmt.Errorf("master_keys.keys is empty")
	}
	for id, k := range c.MasterKeys.Keys {
		if id == "" || strings.ContainsAny(id, ". ") {
			return fmt.Errorf("master key id %q must be non-empty and contain no dots or spaces", id)
		}
		if _, err := ParseMasterKey(k); err != nil {
			return fmt.Errorf("master key %q: %w", id, err)
		}
	}
	if _, ok := c.MasterKeys.Keys[c.MasterKeys.Active]; !ok {
		return fmt.Errorf("master_keys.active %q is not in master_keys.keys", c.MasterKeys.Active)
	}

	issuers := map[string]bool{}
	for _, iss := range c.Issuers {
		u, err := url.Parse(iss.URL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return fmt.Errorf("issuer %q is not a valid URL", iss.URL)
		}
		if issuers[iss.URL] {
			return fmt.Errorf("issuer %q listed twice", iss.URL)
		}
		for _, alg := range iss.Algorithms {
			if !slices.Contains(SupportedJWTAlgorithms, alg) {
				return fmt.Errorf("issuer %q: unsupported algorithm %q (supported: %s)", iss.URL, alg, strings.Join(SupportedJWTAlgorithms, ", "))
			}
		}
		issuers[iss.URL] = true
	}

	tokens := map[string]bool{}
	digests := map[[32]byte]bool{}
	for _, t := range c.Tokens {
		if t.Name == "" {
			return fmt.Errorf("token with empty name")
		}
		if tokens[t.Name] {
			return fmt.Errorf("token %q listed twice", t.Name)
		}
		tokens[t.Name] = true
		if (t.Token == "") == (t.SHA256 == "") {
			return fmt.Errorf("token %q: exactly one of token or sha256 must be set", t.Name)
		}
		if t.Token != "" && len(t.Token) < 32 {
			return fmt.Errorf("token %q: value must be at least 32 characters", t.Name)
		}
		d, err := t.Digest()
		if err != nil {
			return fmt.Errorf("token %q: %w", t.Name, err)
		}
		if digests[d] {
			return fmt.Errorf("token %q: same value as another token", t.Name)
		}
		digests[d] = true
	}

	checkMembers := func(where string, ms []Member) error {
		for i, m := range ms {
			switch {
			case m.Token != "" && (m.Issuer != "" || m.Subject != "" || len(m.Claims) > 0):
				return fmt.Errorf("%s member %d: token members cannot set issuer/subject/claims", where, i)
			case m.Token != "":
				if !tokens[m.Token] {
					return fmt.Errorf("%s member %d: unknown token %q", where, i, m.Token)
				}
			case m.Issuer != "":
				if !issuers[m.Issuer] {
					return fmt.Errorf("%s member %d: issuer %q is not configured", where, i, m.Issuer)
				}
				if m.Subject == "" {
					return fmt.Errorf("%s member %d: subject is required (use \"*\" to match any)", where, i)
				}
			default:
				return fmt.Errorf("%s member %d: must set token or issuer", where, i)
			}
		}
		return nil
	}

	for name, p := range c.Policies {
		if name == "" {
			return fmt.Errorf("policy with empty name")
		}
		if err := checkMembers("policy "+name, p.Members); err != nil {
			return err
		}
		if len(p.Ops) == 0 {
			return fmt.Errorf("policy %s: no ops", name)
		}
		for _, op := range p.Ops {
			if !validOps[op] {
				return fmt.Errorf("policy %s: unknown op %q", name, op)
			}
		}
	}
	if err := checkMembers("self_service", c.SelfService); err != nil {
		return err
	}
	if err := checkMembers("admins", c.Admins); err != nil {
		return err
	}
	for _, k := range c.RevokedKeys {
		if b, err := hex.DecodeString(k); err != nil || len(b) != 16 {
			return fmt.Errorf("revoked key %q is not a 32-character hex key ID", k)
		}
	}
	return nil
}
