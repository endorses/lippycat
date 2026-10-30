//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/tlsutil"
)

// ValidateAPIKey checks a configured credential without including it in errors.
// An empty key means authentication is not configured.
func ValidateAPIKey(key string) error {
	if len(key) > 4096 {
		return errors.New("hunter API key must contain 1–4096 printable ASCII bytes")
	}
	for i := range len(key) {
		if key[i] < 0x20 || key[i] > 0x7e {
			return errors.New("hunter API key must contain 1–4096 printable ASCII bytes")
		}
	}
	return nil
}

// ValidateSecurityConfig loads credential files before any capture or store is
// opened. Dialing repeats validation so reconnects do not ignore changed files.
func ValidateSecurityConfig(config Config) error {
	productionMode, err := tlsutil.ValidateProductionMode()
	if err != nil {
		return err
	}
	if err := ValidateAPIKey(config.APIKey); err != nil {
		return err
	}
	if !config.TLSEnabled {
		if productionMode {
			return errors.New("LIPPYCAT_PRODUCTION=true does not allow insecure hunter connections")
		}
		if config.APIKey != "" {
			return errors.New("hunter API key requires TLS")
		}
		if config.TLSCertFile != "" || config.TLSKeyFile != "" || config.TLSCAFile != "" || config.TLSSkipVerify || config.TLSServerNameOverride != "" {
			return errors.New("hunter TLS settings require TLS (cannot use with --insecure)")
		}
		return nil
	}
	_, err = tlsutil.BuildClientCredentials(tlsutil.ClientConfig{
		CAFile: config.TLSCAFile, CertFile: config.TLSCertFile,
		KeyFile: config.TLSKeyFile, SkipVerify: config.TLSSkipVerify,
		ServerNameOverride: config.TLSServerNameOverride,
	})
	if err != nil {
		return fmt.Errorf("hunter TLS configuration: %w", err)
	}
	return nil
}

// The same credentials are attached to both ClientConns, covering every unary
// RPC and stream, including services instantiated by packet/policy/media hooks.
type apiKeyCredentials struct{ key string }

func (c apiKeyCredentials) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{auth.APIKeyMetadataKey: c.key}, nil
}

func (apiKeyCredentials) RequireTransportSecurity() bool { return true }
