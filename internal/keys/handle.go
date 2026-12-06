// Package keys implements handle sealing and the cryptographic operations.
package keys

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"

	"lds.li/flykms/internal/handlepb"
)

// Handle format:
//
//	fk1.<base64url(HandleHeader)>.<base64url(AES-256-GCM(master, material, aad))>
//
// where aad = handleAADPrefix || header bytes. The header bytes are used
// verbatim as transmitted, so serialization needn't be deterministic.
const (
	handlePrefix    = "fk1."
	handleAADPrefix = "flykms/handle/v1\x00"
)

// ErrInvalidHandle is returned for handles that are malformed or that fail
// authentication (tampered, or sealed by a different service/master key).
var ErrInvalidHandle = errors.New("invalid handle")

// Master holds the master keys handles are sealed with.
type Master struct {
	active string
	keys   map[string]cipher.AEAD
}

// NewMaster builds a Master from raw 32-byte keys.
func NewMaster(active string, keys map[string][]byte) (*Master, error) {
	m := &Master{active: active, keys: map[string]cipher.AEAD{}}
	for id, k := range keys {
		if len(k) != 32 {
			return nil, fmt.Errorf("master key %s: must be 32 bytes", id)
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		a, err := cipher.NewGCMWithRandomNonce(b)
		if err != nil {
			return nil, err
		}
		m.keys[id] = a
	}
	if _, ok := m.keys[active]; !ok {
		return nil, fmt.Errorf("active master key %q not present", active)
	}
	return m, nil
}

// Active returns the ID of the master key new handles are sealed with.
func (m *Master) Active() string { return m.active }

// Seal seals material under the active master key. hdr.MasterKeyId is set.
func (m *Master) Seal(hdr *handlepb.HandleHeader, material []byte) (string, error) {
	hdr = proto.CloneOf(hdr)
	hdr.MasterKeyId = m.active
	hb, err := proto.Marshal(hdr)
	if err != nil {
		return "", err
	}
	ct := m.keys[m.active].Seal(nil, nil, material, aad(hb))
	return handlePrefix + base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(ct), nil
}

// Open authenticates and unseals a handle.
func (m *Master) Open(handle string) (*handlepb.HandleHeader, []byte, error) {
	rest, ok := strings.CutPrefix(handle, handlePrefix)
	if !ok {
		return nil, nil, fmt.Errorf("%w: unknown format", ErrInvalidHandle)
	}
	hs, cs, ok := strings.Cut(rest, ".")
	if !ok {
		return nil, nil, fmt.Errorf("%w: malformed", ErrInvalidHandle)
	}
	hb, err := base64.RawURLEncoding.DecodeString(hs)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: malformed header", ErrInvalidHandle)
	}
	ct, err := base64.RawURLEncoding.DecodeString(cs)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: malformed body", ErrInvalidHandle)
	}
	hdr := &handlepb.HandleHeader{}
	if err := proto.Unmarshal(hb, hdr); err != nil {
		return nil, nil, fmt.Errorf("%w: malformed header", ErrInvalidHandle)
	}
	a, ok := m.keys[hdr.GetMasterKeyId()]
	if !ok {
		return nil, nil, fmt.Errorf("%w: master key %q not available", ErrInvalidHandle, hdr.GetMasterKeyId())
	}
	material, err := a.Open(nil, nil, ct, aad(hb))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: authentication failed", ErrInvalidHandle)
	}
	return hdr, material, nil
}

func aad(hb []byte) []byte {
	return append([]byte(handleAADPrefix), hb...)
}
