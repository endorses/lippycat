//go:build processor || tap || all

package processor

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/tlsutil"
	"google.golang.org/grpc/credentials"
)

// validateProcessorSecurityConfig preserves the processor's production TLS and
// verified client-certificate requirements before stores or output managers open.
// Returned credentials can be used directly by Start after its repeated check.
func validateProcessorSecurityConfig(config Config) (credentials.TransportCredentials, error) {
	production, err := tlsutil.ValidateProductionMode()
	if err != nil {
		return nil, err
	}
	if production {
		if !config.TLSEnabled {
			return nil, fmt.Errorf("LIPPYCAT_PRODUCTION=true requires TLS to be enabled")
		}
		if !config.TLSClientAuth {
			return nil, fmt.Errorf("LIPPYCAT_PRODUCTION=true requires TLSClientAuth=true for mutual TLS authentication")
		}
	}
	if config.UpstreamAddr != "" || len(config.UpstreamProcessors) != 0 {
		address := config.UpstreamAddr
		if len(config.UpstreamProcessors) != 0 {
			address = ""
		}
		if _, err := upstream.NormalizeTransportEndpoints(address, config.UpstreamProcessors, config.TLSEnabled); err != nil {
			return nil, err
		}
		if err := tlsutil.ValidateClientTransport(config.TLSEnabled, false); err != nil {
			return nil, err
		}
		if config.TLSEnabled {
			if _, err := tlsutil.BuildClientCredentials(tlsutil.ClientConfig{CAFile: config.TLSCAFile, CertFile: config.TLSCertFile, KeyFile: config.TLSKeyFile}); err != nil {
				return nil, fmt.Errorf("processor upstream TLS configuration: %w", err)
			}
		}
	}
	if !config.TLSEnabled {
		return nil, nil
	}
	credentials, err := tlsutil.BuildServerCredentials(tlsutil.ServerConfig{CertFile: config.TLSCertFile, KeyFile: config.TLSKeyFile, CAFile: config.TLSCAFile, ClientAuth: config.TLSClientAuth})
	if err != nil {
		return nil, fmt.Errorf("processor TLS configuration: %w", err)
	}
	return credentials, nil
}

// ValidateSecurityConfig checks the processor's actual transport credentials
// without opening stores, listeners or capture sources. Command preflight uses
// the same rules as New and Start.
func ValidateSecurityConfig(config Config) error {
	_, err := validateProcessorSecurityConfig(config)
	return err
}
