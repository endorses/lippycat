package upstream

import (
	"errors"

	"github.com/endorses/lippycat/internal/pkg/failover"
)

// NormalizeTransportEndpoints applies the existing endpoint shape and TLS
// identity constraints without creating a manager, connection pool, or store.
func NormalizeTransportEndpoints(address string, endpoints []failover.Endpoint, tlsEnabled bool) ([]failover.Endpoint, error) {
	normalized, err := failover.NormalizeEndpoints(address, endpoints)
	if !tlsEnabled {
		for _, endpoint := range normalized {
			if endpoint.TLSServerName != "" {
				err = errors.Join(err, errors.New("tls_server_name requires TLS"))
			}
		}
	}
	return normalized, err
}
