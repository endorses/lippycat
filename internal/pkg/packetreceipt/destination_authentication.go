package packetreceipt

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
	"google.golang.org/protobuf/proto"
)

const (
	DestinationAuthenticationVersion           uint32 = 1
	DestinationAuthenticationChallengeSize            = 32
	MaxDestinationAuthenticationRequestBytes          = 4 << 10
	MaxDestinationAuthenticationStatementBytes        = 128 << 10
	MaxDestinationAuthenticationSignatureBytes        = 65536
	MaxDestinationAuthenticationVersions              = 4
)

var ErrDestinationAuthenticationUnsupported = errors.New("raw destination authentication version is unsupported")

// ValidateDestinationAuthRequest validates bounded shape, not origin authority
// or delegation. The receiver must authenticate those before signing a decision.
func ValidateDestinationAuthRequest(request *data.RawDestinationAuthRequest) error {
	if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 || ValidIdentity(request.Identity) != nil || len(request.Challenge) != DestinationAuthenticationChallengeSize || len(request.SupportedVersions) == 0 || len(request.SupportedVersions) > MaxDestinationAuthenticationVersions || request.RelayId != "" && !validDestinationAuthIdentifier(request.RelayId) {
		return errors.New("invalid raw destination authentication request")
	}
	for i, version := range request.SupportedVersions {
		if version == 0 {
			return errors.New("invalid raw destination authentication version offer")
		}
		for _, previous := range request.SupportedVersions[:i] {
			if previous == version {
				return errors.New("duplicate raw destination authentication version offer")
			}
		}
	}
	if proto.Size(request) > MaxDestinationAuthenticationRequestBytes {
		return errors.New("raw destination authentication request exceeds byte bound")
	}
	return nil
}

func SelectDestinationAuthenticationVersion(request *data.RawDestinationAuthRequest) (uint32, error) {
	if err := ValidateDestinationAuthRequest(request); err != nil {
		return 0, err
	}
	for _, version := range request.SupportedVersions {
		if version == DestinationAuthenticationVersion {
			return version, nil
		}
	}
	return 0, ErrDestinationAuthenticationUnsupported
}

func validDestinationAuthIdentifier(value string) bool {
	return value != "" && len(value) <= 256 && utf8.ValidString(value) && !strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func validateDestinationAuthStatement(statement *data.RawDestinationAuthStatement) error {
	if statement == nil || len(statement.ProtoReflect().GetUnknown()) != 0 || statement.Version != DestinationAuthenticationVersion || ValidIdentity(statement.Identity) != nil || len(statement.Challenge) != DestinationAuthenticationChallengeSize || !validDestinationAuthIdentifier(statement.AuthorityId) || len(statement.Signature) > MaxDestinationAuthenticationSignatureBytes {
		return errors.New("invalid raw destination authentication statement")
	}
	switch statement.Decision {
	case data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_AUTHENTICATION_REJECTED:
	default:
		return errors.New("invalid raw destination authentication decision")
	}
	if proto.Size(statement) > MaxDestinationAuthenticationStatementBytes {
		return errors.New("raw destination authentication statement exceeds byte bound")
	}
	return nil
}

func destinationAuthenticationBytes(statement *data.RawDestinationAuthStatement) ([]byte, error) {
	copyStatement := proto.Clone(statement).(*data.RawDestinationAuthStatement)
	copyStatement.Signature = nil
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(copyStatement)
	return append([]byte("lippycat/raw-destination-authentication/v1\x00"), encoded...), err
}

// SignDestinationAuthentication signs a fresh request-bound decision. It does
// not authenticate the origin or authorize denial of an unrelated identity.
// Version and decision must be supplied explicitly; only AuthorityId is assigned.
func (s *Signer) SignDestinationAuthentication(statement *data.RawDestinationAuthStatement) error {
	if s == nil || s.key == nil || !validDestinationAuthIdentifier(s.authority) || statement == nil {
		return errors.New("raw destination authentication signer and statement are required")
	}
	// Check all attacker-sized fields before cloning, without requiring the caller
	// to supply the configured authority that this signer exclusively owns.
	if len(statement.Signature) > MaxDestinationAuthenticationSignatureBytes || (statement.AuthorityId != "" && statement.AuthorityId != s.authority) || len(statement.ProtoReflect().GetUnknown()) != 0 || ValidIdentity(statement.Identity) != nil || len(statement.Challenge) != DestinationAuthenticationChallengeSize {
		return errors.New("invalid raw destination authentication signing input")
	}
	candidate := proto.Clone(statement).(*data.RawDestinationAuthStatement)
	candidate.AuthorityId = s.authority
	candidate.Signature = nil
	if err := validateDestinationAuthStatement(candidate); err != nil {
		return err
	}
	if err := supportedKey(s.key.Public()); err != nil {
		return err
	}
	input, err := destinationAuthenticationBytes(candidate)
	if err != nil {
		return fmt.Errorf("encode raw destination authentication: %w", err)
	}
	digest := sha256.Sum256(input)
	message := digest[:]
	var options crypto.SignerOpts = crypto.SHA256
	if _, ok := s.key.Public().(ed25519.PublicKey); ok {
		message = input
		options = crypto.Hash(0)
	}
	signature, err := s.key.Sign(rand.Reader, message, options)
	if err != nil {
		return fmt.Errorf("sign raw destination authentication: %w", err)
	}
	if len(signature) == 0 || len(signature) > MaxDestinationAuthenticationSignatureBytes {
		return errors.New("raw destination authentication signature exceeds bound")
	}
	statement.AuthorityId = candidate.AuthorityId
	statement.Signature = signature
	return nil
}

// VerifyDestinationAuthentication requires this outstanding request's nonce,
// complete identity and offered version. RelayId selects no cryptographic trust.
// Callers still fence current stream/generation and local access-state CAS.
func (v *Verifier) VerifyDestinationAuthentication(statement *data.RawDestinationAuthStatement, request *data.RawDestinationAuthRequest) error {
	if v == nil || v.key == nil {
		return errors.New("raw destination authentication verifier is required")
	}
	selected, err := SelectDestinationAuthenticationVersion(request)
	if err != nil {
		return err
	}
	if err := validateDestinationAuthStatement(statement); err != nil {
		return err
	}
	if statement.Version != selected || statement.AuthorityId != v.authority || !proto.Equal(statement.Identity, request.Identity) || !bytes.Equal(statement.Challenge, request.Challenge) || len(statement.Signature) == 0 {
		return errors.New("raw destination authentication request or authority mismatch")
	}
	input, err := destinationAuthenticationBytes(statement)
	if err != nil {
		return fmt.Errorf("encode raw destination authentication: %w", err)
	}
	digest := sha256.Sum256(input)
	valid := false
	switch key := v.key.(type) {
	case ed25519.PublicKey:
		valid = ed25519.Verify(key, input, statement.Signature)
	case *ecdsa.PublicKey:
		valid = ecdsa.VerifyASN1(key, digest[:], statement.Signature)
	case *rsa.PublicKey:
		valid = rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], statement.Signature) == nil
	}
	if !valid {
		return errors.New("raw destination authentication signature rejected")
	}
	return nil
}
