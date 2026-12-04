// Package policy decides what principals may do.
package policy

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"lds.li/flykms/internal/auth"
	"lds.li/flykms/internal/config"
	"lds.li/flykms/internal/handlepb"
)

// ErrDenied is returned when a principal isn't allowed an operation. Details
// are in the wrapped message for logging, and shouldn't go to the caller.
var ErrDenied = errors.New("permission denied")

type Engine struct {
	policies    map[string]policy
	selfService []config.Member
	admins      []config.Member
	revoked     map[string]bool
}

type policy struct {
	members []config.Member
	ops     map[config.Op]bool
}

func New(cfg *config.Config) *Engine {
	e := &Engine{
		policies:    map[string]policy{},
		selfService: cfg.SelfService,
		admins:      cfg.Admins,
		revoked:     map[string]bool{},
	}
	for name, p := range cfg.Policies {
		ops := map[config.Op]bool{}
		for _, op := range p.Ops {
			ops[op] = true
		}
		e.policies[name] = policy{members: p.Members, ops: ops}
	}
	for _, k := range cfg.RevokedKeys {
		e.revoked[strings.ToLower(k)] = true
	}
	return e
}

// IsAdmin reports whether p is an admin.
func (e *Engine) IsAdmin(p *auth.Principal) bool { return matchAny(e.admins, p) }

// IsSelfService reports whether p may create keys bound to itself.
func (e *Engine) IsSelfService(p *auth.Principal) bool { return matchAny(e.selfService, p) }

// CanCreate checks whether p may create a key with the given binding. An
// empty policy name means bound to p.
func (e *Engine) CanCreate(p *auth.Principal, policyName string) error {
	if policyName == "" {
		if !e.IsSelfService(p) {
			return fmt.Errorf("%w: %s is not allowed self-service key creation", ErrDenied, p)
		}
		return nil
	}
	if _, ok := e.policies[policyName]; !ok {
		return fmt.Errorf("%w: unknown policy %q", ErrDenied, policyName)
	}
	if !e.IsAdmin(p) {
		return fmt.Errorf("%w: %s is not an admin", ErrDenied, p)
	}
	return nil
}

// CanRewrap checks whether p may rewrap the handle.
func (e *Engine) CanRewrap(p *auth.Principal, hdr *handlepb.HandleHeader) error {
	if err := e.checkRevoked(hdr); err != nil {
		return err
	}
	if !e.IsAdmin(p) {
		return fmt.Errorf("%w: %s is not an admin", ErrDenied, p)
	}
	return nil
}

// Authorize checks whether p may perform op with the key described by hdr.
// Owners of self-service keys may perform every op on them.
func (e *Engine) Authorize(p *auth.Principal, hdr *handlepb.HandleHeader, op config.Op) error {
	if err := e.checkRevoked(hdr); err != nil {
		return err
	}
	switch b := hdr.GetBinding().(type) {
	case *handlepb.HandleHeader_Owner:
		if b.Owner == p.String() {
			return nil
		}
		return fmt.Errorf("%w: key owned by %s, caller is %s", ErrDenied, b.Owner, p)
	case *handlepb.HandleHeader_Policy:
		pol, ok := e.policies[b.Policy]
		if !ok {
			return fmt.Errorf("%w: key bound to unknown policy %q", ErrDenied, b.Policy)
		}
		if !matchAny(pol.members, p) {
			return fmt.Errorf("%w: %s is not a member of policy %s", ErrDenied, p, b.Policy)
		}
		if !pol.ops[op] {
			return fmt.Errorf("%w: policy %s does not grant %s", ErrDenied, b.Policy, op)
		}
		return nil
	}
	return fmt.Errorf("%w: key has no binding", ErrDenied)
}

func (e *Engine) checkRevoked(hdr *handlepb.HandleHeader) error {
	if e.revoked[hex.EncodeToString(hdr.GetKeyId())] {
		return fmt.Errorf("%w: key %x is revoked", ErrDenied, hdr.GetKeyId())
	}
	return nil
}

func matchAny(ms []config.Member, p *auth.Principal) bool {
	for _, m := range ms {
		if match(m, p) {
			return true
		}
	}
	return false
}

func match(m config.Member, p *auth.Principal) bool {
	if m.Token != "" {
		return p.Kind == auth.KindToken && p.TokenName == m.Token
	}
	if p.Kind != auth.KindOIDC || p.Issuer != m.Issuer {
		return false
	}
	if prefix, ok := strings.CutSuffix(m.Subject, "*"); ok {
		if !strings.HasPrefix(p.Subject, prefix) {
			return false
		}
	} else if p.Subject != m.Subject {
		return false
	}
	for k, want := range m.Claims {
		got, ok := p.Claims[k].(string)
		if !ok || got != want {
			return false
		}
	}
	return true
}
