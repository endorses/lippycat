//go:build tap || all

package tap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestSecurityValidationPrecedesDebugListener(t *testing.T) {
	previous := *viper.GetViper()
	previousFlags := filterStoreFlags
	t.Cleanup(func() { *viper.GetViper() = previous; filterStoreFlags = previousFlags })
	for _, tc := range []struct{ yaml, production, want string }{
		{"insecure: SECRET-invalid", "", "tap.insecure must be true or false"},
		{"insecure: null", "", "tap.insecure must be true or false"},
		{"tls:\n    client_auth: 1", "", "tap.tls.client_auth must be true or false"},
		{"insecure: true", "TRUE", "does not allow --insecure"},
		{"insecure: false", "SECRET-production", "LIPPYCAT_PRODUCTION"},
	} {
		viper.Reset()
		t.Setenv("LIPPYCAT_PRODUCTION", tc.production)
		filterStoreFlags = pflag.NewFlagSet("security", pflag.ContinueOnError)
		var insecure, other bool
		cmdutil.RegisterSecurityBoolFlag(filterStoreFlags, &insecure, "insecure", "tap.insecure", "test")
		cmdutil.RegisterSecurityBoolFlag(filterStoreFlags, &other, "tls-client-auth", "tap.tls.client_auth", "test")
		path := filepath.Join(t.TempDir(), "security.yaml")
		require.NoError(t, os.WriteFile(path, []byte("tap:\n  "+tc.yaml+"\n  debug_listen: 0.0.0.0:0\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		err := TapCmd.PersistentPreRunE(TapCmd, nil)
		require.ErrorContains(t, err, tc.want)
		require.NotContains(t, err.Error(), "SECRET")
		require.NotContains(t, err.Error(), "debug", "security must fail before debug listener validation")
	}
}

func TestTapCredentialFilesFailBeforeDebugActivation(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), filterStoreFlags
	t.Cleanup(func() { *viper.GetViper() = previous; filterStoreFlags = previousFlags })
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, tc := range []struct{ yaml, want string }{
		{"cert_file: /missing/cert.pem", "key file not specified"},
		{"key_file: /missing/key.pem", "certificate or key file not specified"},
		{"cert_file: /missing/cert.pem\n    key_file: /missing/key.pem", "load server certificate"},
		{"cert_file: /missing/cert.pem\n    key_file: /missing/key.pem\n    ca_file: /missing/ca.pem", "load server certificate"},
	} {
		viper.Reset()
		filterStoreFlags = pflag.NewFlagSet("credentials", pflag.ContinueOnError)
		path := filepath.Join(t.TempDir(), "security.yaml")
		require.NoError(t, os.WriteFile(path, []byte("tap:\n  debug_listen: 0.0.0.0:0\n  tls:\n    "+tc.yaml+"\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		err := TapCmd.PersistentPreRunE(TapCmd, nil)
		require.ErrorContains(t, err, tc.want)
		require.NotContains(t, err.Error(), "debug")
	}
}

func TestTapTrustAndMismatchedKeyFailBeforeDebugActivation(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), filterStoreFlags
	t.Cleanup(func() { *viper.GetViper() = previous; filterStoreFlags = previousFlags })
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	dir := t.TempDir()
	writePair := func(name string) (string, string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		require.NoError(t, err)
		encodedKey, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)
		certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
		require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encodedKey}), 0600))
		return certPath, keyPath
	}
	certPath, keyPath := writePair("server")
	_, otherKey := writePair("other")
	malformedCA := filepath.Join(dir, "invalid-ca.pem")
	require.NoError(t, os.WriteFile(malformedCA, []byte("not a certificate"), 0600))
	for _, tc := range []struct{ key, ca, want string }{
		{otherKey, malformedCA, "private key does not match public key"},
		{keyPath, filepath.Join(dir, "missing-ca.pem"), "read CA certificate"},
		{keyPath, malformedCA, "parse CA certificate"},
	} {
		viper.Reset()
		filterStoreFlags = pflag.NewFlagSet("credentials", pflag.ContinueOnError)
		viper.Set("tap.debug_listen", "0.0.0.0:0")
		viper.Set("tap.tls.cert_file", certPath)
		viper.Set("tap.tls.key_file", tc.key)
		viper.Set("tap.tls.ca_file", tc.ca)
		viper.Set("tap.tls.client_auth", true)
		err := TapCmd.PersistentPreRunE(TapCmd, nil)
		require.ErrorContains(t, err, tc.want)
		require.NotContains(t, err.Error(), "debug")
	}
}
