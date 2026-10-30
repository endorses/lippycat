package tlsutil

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProductionModeStrictCommonPolicy(t *testing.T) {
	for _, tc := range []struct {
		value            string
		enabled, invalid bool
	}{
		{"", false, false}, {" \t\n", false, false}, {"false", false, false}, {" FaLsE ", false, false},
		{"true", true, false}, {"TRUE", true, false}, {" TrUe \n", true, false},
		{"1", false, true}, {"0", false, true}, {"yes", false, true}, {"sensitive-invalid", false, true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("LIPPYCAT_PRODUCTION", tc.value)
			enabled, err := ValidateProductionMode()
			require.Equal(t, tc.enabled, enabled)
			if tc.invalid {
				require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION must be true or false")
				require.NotContains(t, err.Error(), tc.value)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.enabled || tc.invalid, ProductionMode(), "boolean compatibility callers must fail closed")
		})
	}
}

func TestInvalidProductionModeRejectsCredentialBuildersBeforeFileAccess(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "sensitive-invalid")
	client, err := BuildClientCredentials(ClientConfig{CAFile: "/missing/CA"})
	require.Nil(t, client)
	require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION must be true or false")
	require.NotContains(t, err.Error(), "sensitive-invalid")
	server, err := BuildServerCredentials(ServerConfig{CertFile: "/missing/cert", KeyFile: "/missing/key"})
	require.Nil(t, server)
	require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION must be true or false")
	require.NotContains(t, err.Error(), "sensitive-invalid")
}

func TestClientTransportPolicyPreservesDisabledAndVerifiedTLSModes(t *testing.T) {
	for _, production := range []string{"", " \t", "false", " FaLsE "} {
		t.Setenv("LIPPYCAT_PRODUCTION", production)
		require.NoError(t, ValidateClientTransport(false, false))
		require.NoError(t, ValidateClientTransport(true, true))
	}
	t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
	require.NoError(t, ValidateClientTransport(true, false), "generic client policy must not require client certificates")
	require.Error(t, ValidateClientTransport(false, false))
	require.Error(t, ValidateClientTransport(true, true))
	t.Setenv("LIPPYCAT_PRODUCTION", "sensitive-invalid")
	for _, enabled := range []bool{false, true} {
		err := ValidateClientTransport(enabled, false)
		require.ErrorContains(t, err, "must be true or false")
		require.NotContains(t, err.Error(), "sensitive-invalid")
	}
}
