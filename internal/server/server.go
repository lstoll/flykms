// Package server implements the KMSService RPCs.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"

	"connectrpc.com/connect/v2"

	"lds.li/flykms/client/flykmsv1"
	"lds.li/flykms/client/flykmsv1/flykmsv1connect"
	"lds.li/flykms/internal/auth"
	"lds.li/flykms/internal/config"
	"lds.li/flykms/internal/handlepb"
	"lds.li/flykms/internal/keys"
	"lds.li/flykms/internal/policy"
)

type Server struct {
	flykmsv1connect.UnimplementedKMSServiceHandler

	log    *slog.Logger
	authn  *auth.Authenticator
	master *keys.Master
	policy *policy.Engine
	now    func() time.Time
}

var _ flykmsv1connect.KMSServiceHandler = (*Server)(nil)

func New(log *slog.Logger, authn *auth.Authenticator, master *keys.Master, pol *policy.Engine) *Server {
	return &Server{log: log, authn: authn, master: master, policy: pol, now: time.Now}
}

// Register registers the service and its auth interceptor on a new
// connect.Server.
func (s *Server) Register() *connect.Server {
	cs := connect.NewServer(s.authInterceptor)
	flykmsv1connect.RegisterKMSServiceHandler(cs, s)
	return cs
}

// authInterceptor authenticates every call before any payload is decoded.
func (s *Server) authInterceptor(next connect.ServerFunc) connect.ServerFunc {
	return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
		info, ok := connect.CallInfoForServerContext(ctx)
		if !ok {
			return connect.NewError(connect.CodeInternal, "no call info")
		}
		md := requestMeta{
			procedure: spec.Procedure,
			clientIP:  info.RequestHeader().Get("Fly-Client-IP"),
			requestID: info.RequestHeader().Get("Fly-Request-Id"),
		}
		if md.clientIP == "" {
			md.clientIP = info.PeerAddr
		}
		ctx = context.WithValue(ctx, requestMetaKey{}, md)
		p, err := s.authn.Authenticate(ctx, info.RequestHeader().Get("Authorization"))
		if err != nil {
			s.log.WarnContext(ctx, "audit", append(md.attrs(), "op", "authenticate", "result", "unauthenticated", "err", err)...)
			return connect.NewError(connect.CodeUnauthenticated, "unauthenticated")
		}
		return next(auth.WithPrincipal(ctx, p), spec, stream)
	}
}

// requestMeta is per-request context for audit logs. Behind the Fly proxy
// the TCP peer is the proxy, so the client IP comes from Fly-Client-IP.
type requestMeta struct {
	procedure string
	clientIP  string
	requestID string
}

type requestMetaKey struct{}

func (m requestMeta) attrs() []any {
	a := []any{"procedure", m.procedure, "client_ip", m.clientIP}
	if m.requestID != "" {
		a = append(a, "request_id", m.requestID)
	}
	return a
}

func metaFrom(ctx context.Context) requestMeta {
	m, _ := ctx.Value(requestMetaKey{}).(requestMeta)
	return m
}

// principalAttrs adds token details useful for tracing a call back to a
// workload: the token ID, and for Kubernetes service account tokens the pod.
func principalAttrs(p *auth.Principal) []any {
	a := []any{"principal", p.String()}
	if p.Kind != auth.KindOIDC {
		return a
	}
	if jti, ok := p.Claims["jti"].(string); ok && jti != "" {
		a = append(a, "jti", jti)
	}
	if k8s, ok := p.Claims["kubernetes.io"].(map[string]any); ok {
		if pod, ok := k8s["pod"].(map[string]any); ok {
			if name, ok := pod["name"].(string); ok {
				a = append(a, "k8s_pod", name)
			}
		}
		if node, ok := k8s["node"].(map[string]any); ok {
			if name, ok := node["name"].(string); ok {
				a = append(a, "k8s_node", name)
			}
		}
	}
	return a
}

func principal(ctx context.Context) (*auth.Principal, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok {
		return nil, connect.NewError(connect.CodeUnauthenticated, "unauthenticated")
	}
	return p, nil
}

// audit logs the outcome of an operation and maps internal errors to RPC
// errors, keeping authorization details out of responses.
func (s *Server) audit(ctx context.Context, op string, p *auth.Principal, hdr *handlepb.HandleHeader, err error) error {
	attrs := append(metaFrom(ctx).attrs(), "op", op)
	attrs = append(attrs, principalAttrs(p)...)
	if hdr != nil {
		attrs = append(attrs, "key_id", hex.EncodeToString(hdr.GetKeyId()), "alg", hdr.GetAlgorithm().String(), "master_key_id", hdr.GetMasterKeyId())
		switch b := hdr.GetBinding().(type) {
		case *handlepb.HandleHeader_Policy:
			attrs = append(attrs, "policy", b.Policy)
		case *handlepb.HandleHeader_Owner:
			attrs = append(attrs, "owner", b.Owner)
		}
	}
	if err == nil {
		s.log.InfoContext(ctx, "audit", append(attrs, "result", "ok")...)
		return nil
	}
	s.log.WarnContext(ctx, "audit", append(attrs, "result", "error", "err", err)...)
	switch {
	case errors.Is(err, policy.ErrDenied):
		return connect.NewError(connect.CodePermissionDenied, "permission denied")
	case errors.Is(err, keys.ErrInvalidHandle):
		return connect.NewError(connect.CodeInvalidArgument, err.Error())
	case errors.Is(err, keys.ErrWrongKeyType), errors.Is(err, keys.ErrBadInput):
		return connect.NewError(connect.CodeInvalidArgument, err.Error())
	}
	return connect.NewError(connect.CodeInternal, "internal error")
}

// load opens a handle and authorizes op on it.
func (s *Server) load(ctx context.Context, opName string, handle string, op config.Op) (*auth.Principal, *handlepb.HandleHeader, *keys.Key, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	hdr, material, err := s.master.Open(handle)
	if err != nil {
		return nil, nil, nil, s.audit(ctx, opName, p, nil, err)
	}
	if err := s.policy.Authorize(p, hdr, op); err != nil {
		return nil, nil, nil, s.audit(ctx, opName, p, hdr, err)
	}
	k, err := keys.Parse(hdr.GetAlgorithm(), material)
	if err != nil {
		return nil, nil, nil, s.audit(ctx, opName, p, hdr, err)
	}
	return p, hdr, k, nil
}

func keyInfo(hdr *handlepb.HandleHeader, k *keys.Key) (*flykmsv1.KeyInfo, error) {
	pub, err := k.PublicKey()
	if err != nil {
		return nil, err
	}
	ki := &flykmsv1.KeyInfo{
		KeyId:       hex.EncodeToString(hdr.GetKeyId()),
		Algorithm:   hdr.GetAlgorithm(),
		PublicKey:   pub,
		CreatedUnix: hdr.GetCreatedUnix(),
	}
	switch b := hdr.GetBinding().(type) {
	case *handlepb.HandleHeader_Policy:
		ki.Policy = b.Policy
	case *handlepb.HandleHeader_Owner:
		ki.Owner = b.Owner
	}
	return ki, nil
}

func (s *Server) CreateKey(ctx context.Context, req *flykmsv1.CreateKeyRequest) (*flykmsv1.CreateKeyResponse, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.policy.CanCreate(p, req.GetPolicy()); err != nil {
		return nil, s.audit(ctx, "create", p, nil, err)
	}
	material, err := keys.Generate(req.GetAlgorithm())
	if err != nil {
		return nil, s.audit(ctx, "create", p, nil, err)
	}
	kid := make([]byte, 16)
	rand.Read(kid)
	hdr := &handlepb.HandleHeader{
		KeyId:       kid,
		Algorithm:   req.GetAlgorithm(),
		CreatedUnix: s.now().Unix(),
		MasterKeyId: s.master.Active(),
	}
	if req.GetPolicy() != "" {
		hdr.Binding = &handlepb.HandleHeader_Policy{Policy: req.GetPolicy()}
	} else {
		hdr.Binding = &handlepb.HandleHeader_Owner{Owner: p.String()}
	}
	handle, err := s.master.Seal(hdr, material)
	if err != nil {
		return nil, s.audit(ctx, "create", p, hdr, err)
	}
	k, err := keys.Parse(hdr.GetAlgorithm(), material)
	if err != nil {
		return nil, s.audit(ctx, "create", p, hdr, err)
	}
	ki, err := keyInfo(hdr, k)
	if err != nil {
		return nil, s.audit(ctx, "create", p, hdr, err)
	}
	_ = s.audit(ctx, "create", p, hdr, nil)
	return &flykmsv1.CreateKeyResponse{Handle: handle, Key: ki}, nil
}

func (s *Server) GetPublicKey(ctx context.Context, req *flykmsv1.GetPublicKeyRequest) (*flykmsv1.GetPublicKeyResponse, error) {
	p, hdr, k, err := s.load(ctx, "public", req.GetHandle(), config.OpPublic)
	if err != nil {
		return nil, err
	}
	ki, err := keyInfo(hdr, k)
	if err := s.audit(ctx, "public", p, hdr, err); err != nil {
		return nil, err
	}
	return &flykmsv1.GetPublicKeyResponse{Key: ki}, nil
}

func (s *Server) Sign(ctx context.Context, req *flykmsv1.SignRequest) (*flykmsv1.SignResponse, error) {
	p, hdr, k, err := s.load(ctx, "sign", req.GetHandle(), config.OpSign)
	if err != nil {
		return nil, err
	}
	var digest, data []byte
	switch in := req.GetInput().(type) {
	case *flykmsv1.SignRequest_Digest:
		digest = nonNil(in.Digest)
	case *flykmsv1.SignRequest_Data:
		data = nonNil(in.Data)
	}
	sig, err := k.Sign(digest, data, req.GetContext())
	if err := s.audit(ctx, "sign", p, hdr, err); err != nil {
		return nil, err
	}
	return &flykmsv1.SignResponse{Signature: sig}, nil
}

// nonNil distinguishes "set to empty" from "unset" for oneof bytes fields.
func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func (s *Server) Encrypt(ctx context.Context, req *flykmsv1.EncryptRequest) (*flykmsv1.EncryptResponse, error) {
	p, hdr, k, err := s.load(ctx, "encrypt", req.GetHandle(), config.OpEncrypt)
	if err != nil {
		return nil, err
	}
	ct, err := k.Encrypt(req.GetPlaintext(), req.GetAssociatedData())
	if err := s.audit(ctx, "encrypt", p, hdr, err); err != nil {
		return nil, err
	}
	return &flykmsv1.EncryptResponse{Ciphertext: ct}, nil
}

func (s *Server) Decrypt(ctx context.Context, req *flykmsv1.DecryptRequest) (*flykmsv1.DecryptResponse, error) {
	p, hdr, k, err := s.load(ctx, "decrypt", req.GetHandle(), config.OpDecrypt)
	if err != nil {
		return nil, err
	}
	pt, err := k.Decrypt(req.GetCiphertext(), req.GetAssociatedData())
	if err := s.audit(ctx, "decrypt", p, hdr, err); err != nil {
		return nil, err
	}
	return &flykmsv1.DecryptResponse{Plaintext: pt}, nil
}

func (s *Server) MAC(ctx context.Context, req *flykmsv1.MACRequest) (*flykmsv1.MACResponse, error) {
	p, hdr, k, err := s.load(ctx, "mac", req.GetHandle(), config.OpSign)
	if err != nil {
		return nil, err
	}
	mac, err := k.MAC(req.GetData())
	if err := s.audit(ctx, "mac", p, hdr, err); err != nil {
		return nil, err
	}
	return &flykmsv1.MACResponse{Mac: mac}, nil
}

func (s *Server) VerifyMAC(ctx context.Context, req *flykmsv1.VerifyMACRequest) (*flykmsv1.VerifyMACResponse, error) {
	p, hdr, k, err := s.load(ctx, "verify_mac", req.GetHandle(), config.OpVerify)
	if err != nil {
		return nil, err
	}
	ok, err := k.VerifyMAC(req.GetData(), req.GetMac())
	if err := s.audit(ctx, "verify_mac", p, hdr, err); err != nil {
		return nil, err
	}
	return &flykmsv1.VerifyMACResponse{Valid: ok}, nil
}

func (s *Server) Rewrap(ctx context.Context, req *flykmsv1.RewrapRequest) (*flykmsv1.RewrapResponse, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	hdr, material, err := s.master.Open(req.GetHandle())
	if err != nil {
		return nil, s.audit(ctx, "rewrap", p, nil, err)
	}
	if err := s.policy.CanRewrap(p, hdr); err != nil {
		return nil, s.audit(ctx, "rewrap", p, hdr, err)
	}
	from := hdr.GetMasterKeyId()
	handle, err := s.master.Seal(hdr, material)
	hdr.MasterKeyId = s.master.Active()
	s.log.InfoContext(ctx, "rewrap", "key_id", hex.EncodeToString(hdr.GetKeyId()), "from_master_key_id", from, "to_master_key_id", hdr.GetMasterKeyId())
	if err := s.audit(ctx, "rewrap", p, hdr, err); err != nil {
		return nil, err
	}
	return &flykmsv1.RewrapResponse{Handle: handle}, nil
}

func (s *Server) WhoAmI(ctx context.Context, _ *flykmsv1.WhoAmIRequest) (*flykmsv1.WhoAmIResponse, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	_ = s.audit(ctx, "whoami", p, nil, nil)
	return &flykmsv1.WhoAmIResponse{
		Principal:   p.String(),
		Admin:       s.policy.IsAdmin(p),
		SelfService: s.policy.IsSelfService(p),
	}, nil
}
