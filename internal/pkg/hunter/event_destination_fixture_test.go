//go:build hunter || all

package hunter

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

const eventFixtureReceiverID = "event-fixture"

// One test-process certificate keeps a receiver's authority stable across
// independent fixture reconstructions of the same retained directory. Each
// caller still owns its certificate files through its own testing lifetime.
var eventFixtureIdentity struct {
	once             sync.Once
	pair             tls.Certificate
	certificate, key []byte
	roots            *x509.CertPool
	err              error
}

func eventFixtureTLS(t *testing.T) (tls.Certificate, string, string, *x509.CertPool) {
	t.Helper()
	eventFixtureIdentity.once.Do(func() {
		public, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			eventFixtureIdentity.err = err
			return
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"edge", "receiver", eventFixtureReceiverID}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
		if err != nil {
			eventFixtureIdentity.err = err
			return
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			eventFixtureIdentity.err = err
			return
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			eventFixtureIdentity.err = err
			return
		}
		eventFixtureIdentity.pair = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
		eventFixtureIdentity.certificate = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		eventFixtureIdentity.key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		eventFixtureIdentity.roots = x509.NewCertPool()
		eventFixtureIdentity.roots.AddCert(parsed)
	})
	require.NoError(t, eventFixtureIdentity.err)
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "event-certificate.pem"), filepath.Join(dir, "event-key.pem")
	require.NoError(t, os.WriteFile(cert, eventFixtureIdentity.certificate, 0600))
	require.NoError(t, os.WriteFile(key, eventFixtureIdentity.key, 0600))
	return eventFixtureIdentity.pair, cert, key, eventFixtureIdentity.roots
}

func eventFixtureBinding(t *testing.T, certificate string) eventdest.Binding {
	t.Helper()
	binding, err := eventdest.LoadBinding(eventFixtureReceiverID, certificate)
	require.NoError(t, err)
	return binding
}

// eventFixtureConfig preserves reliable delivery in constructor and durable
// recovery tests while supplying the production-required authenticated receiver.
func eventFixtureConfig(t *testing.T, cfg Config) Config {
	t.Helper()
	if cfg.ForwardMode != "events" || cfg.EventDeliveryProfile == "memory_only" {
		return cfg
	}
	if cfg.TLSCertFile == "" {
		_, cert, key, _ := eventFixtureTLS(t)
		cfg.TLSEnabled = true
		cfg.TLSCAFile = cert
		cfg.TLSCertFile = cert
		cfg.TLSKeyFile = key
	}
	if cfg.EventDestination == (eventdest.Binding{}) {
		cfg.EventDestination = eventFixtureBinding(t, cfg.TLSCertFile)
	}
	return cfg
}

func eventFixtureSpoolConfig(t *testing.T, cfg eventspool.Config) eventspool.Config {
	t.Helper()
	_, cert, _, _ := eventFixtureTLS(t)
	binding := eventFixtureBinding(t, cert)
	cfg.DestinationID = binding.DestinationID
	cfg.AuthoritySPKIFingerprint = binding.AuthoritySPKIFingerprint
	return cfg
}
func eventFixturePolicy(t *testing.T, policy eventspool.SessionPolicy) eventspool.SessionPolicy {
	t.Helper()
	_, cert, _, _ := eventFixtureTLS(t)
	binding := eventFixtureBinding(t, cert)
	policy.Version = 2
	policy.DestinationID = binding.DestinationID
	policy.AuthoritySPKIFingerprint = binding.AuthoritySPKIFingerprint
	return policy
}
