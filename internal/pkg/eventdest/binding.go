// Package eventdest binds event custody to an authenticated immediate receiver.
// It does not claim downstream or central acknowledgement.
package eventdest

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

const VersionKey = "lippycat-event-destination-version"
const DestinationKey = "lippycat-event-destination-id"
const Version = "1"
const prefix = "lippycat-event-destination-"

type Binding struct {
	DestinationID            string `json:"destination_id"`
	AuthoritySPKIFingerprint string `json:"authority_spki_fingerprint"`
}

func ValidateDestination(id string) error {
	if id == "" || len(id) > 256 || strings.ContainsFunc(id, func(r rune) bool { return r < '!' || r > '~' }) {
		return errors.New("event destination must be a nonempty bounded printable ASCII identifier without whitespace")
	}
	return nil
}
func (b Binding) Validate() error {
	if err := ValidateDestination(b.DestinationID); err != nil {
		return err
	}
	decoded, err := hex.DecodeString(b.AuthoritySPKIFingerprint)
	if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != b.AuthoritySPKIFingerprint {
		return errors.New("event destination authority SPKI must be a lowercase SHA256 hex fingerprint")
	}
	return nil
}
func LoadBinding(id, path string) (Binding, error) {
	b := Binding{DestinationID: id}
	if err := ValidateDestination(id); err != nil {
		return Binding{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return Binding{}, fmt.Errorf("open event destination certificate: %w", err)
	}
	// Certificate input has the same one-MiB bound as receipt trust material.
	payload, readErr := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	closeErr := f.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return Binding{}, err
	}
	if len(payload) > 1<<20 {
		return Binding{}, errors.New("event destination certificate is oversized")
	}

	block, rest := pem.Decode(payload)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		return Binding{}, errors.New("event destination requires exactly one PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Binding{}, err
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	b.AuthoritySPKIFingerprint = hex.EncodeToString(sum[:])
	return b, nil
}
func ResponseHeaders(id string) (metadata.MD, error) {
	if err := ValidateDestination(id); err != nil {
		return nil, err
	}
	return metadata.Pairs(VersionKey, Version, DestinationKey, id), nil
}
func parse(md metadata.MD, required bool) (string, error) {
	present := false
	for key := range md {
		if strings.HasPrefix(key, prefix) {
			present = true
			if key != VersionKey && key != DestinationKey {
				return "", errors.New("unknown event destination metadata")
			}
		}
	}
	if !required {
		if present {
			return "", errors.New("event destination binding unavailable on legacy service")
		}
		return "", nil
	}
	versions, ids := md.Get(VersionKey), md.Get(DestinationKey)
	if len(versions) != 1 || versions[0] != Version || len(ids) != 1 {
		return "", errors.New("missing, duplicate or unsupported event destination binding")
	}
	if err := ValidateDestination(ids[0]); err != nil {
		return "", err
	}
	return ids[0], nil
}
func WithBinding(ctx context.Context, b Binding) (context.Context, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	existing, _ := metadata.FromOutgoingContext(ctx)
	if _, err := parse(existing, false); err != nil {
		return nil, err
	}
	md := existing.Copy()
	md.Set(VersionKey, Version)
	md.Set(DestinationKey, b.DestinationID)
	return metadata.NewOutgoingContext(ctx, md), nil
}
func tlsState(p *peer.Peer) (tls.ConnectionState, error) {
	if p == nil {
		return tls.ConnectionState{}, errors.New("event destination requires verified TLS peer")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || info.State.Version < tls.VersionTLS12 || len(info.State.VerifiedChains) == 0 || len(info.State.PeerCertificates) == 0 {
		return tls.ConnectionState{}, errors.New("event destination requires verified TLS peer")
	}
	leaf := info.State.PeerCertificates[0]
	valid := false
	for _, chain := range info.State.VerifiedChains {
		if len(chain) > 0 && chain[0].Equal(leaf) {
			valid = true
			break
		}
	}
	if !valid {
		return tls.ConnectionState{}, errors.New("event destination verified TLS chain does not match peer")
	}
	return info.State, nil
}
func RequireVerifiedTLS(ctx context.Context) error {
	p, _ := peer.FromContext(ctx)
	_, err := tlsState(p)
	return err
}
func ValidateRequest(ctx context.Context, id string) error {
	md, _ := metadata.FromIncomingContext(ctx)
	got, err := parse(md, id != "")
	if err != nil {
		return err
	}
	if id == "" {
		return nil
	}
	if err := ValidateDestination(id); err != nil {
		return err
	}
	if got != id {
		return errors.New("event destination request does not match configured receiver")
	}
	return RequireVerifiedTLS(ctx)
}
func VerifyPeerResponse(headers metadata.MD, b Binding, p *peer.Peer) error {
	if err := b.Validate(); err != nil {
		return err
	}
	id, err := parse(headers, true)
	if err != nil {
		return err
	}
	if id != b.DestinationID {
		return errors.New("event destination response mismatch")
	}
	state, err := tlsState(p)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	if hex.EncodeToString(sum[:]) != b.AuthoritySPKIFingerprint {
		return errors.New("event destination authority SPKI mismatch")
	}
	return nil
}
func VerifyResponse(ctx context.Context, headers metadata.MD, b Binding) error {
	p, _ := peer.FromContext(ctx)
	return VerifyPeerResponse(headers, b, p)
}

// ValidateDestinationID validates a configured logical receiver identity.
func ValidateDestinationID(id string) error { return ValidateDestination(id) }
