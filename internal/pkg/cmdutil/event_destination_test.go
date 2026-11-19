package cmdutil

import (
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventdest"
	fixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEventDestinationPrecedenceAndPinnedCertificateAcrossRoles(t *testing.T) {
	trust, _ := fixture.Config(t)
	for _, role := range []string{"hunter", "processor", "tap"} {
		t.Run(role, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader(role+":\n  events:\n    destination_id: file-receiver\n    trusted_cert: "+trust.TrustedCertFile+"\n    ingress:\n      destination_id: local-receiver\n")))
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			flags.String("event-destination-id", "", "")
			flags.String("event-trusted-cert", "", "")
			flags.String("event-ingress-destination-id", "", "")
			binding, err := ResolveEventDestination(v, flags, role)
			require.NoError(t, err)
			expected, err := eventdest.LoadBinding("file-receiver", trust.TrustedCertFile)
			require.NoError(t, err)
			require.Equal(t, expected, binding)
			env := "LIPPYCAT_" + strings.ToUpper(role) + "_EVENTS_"
			t.Setenv(env+"DESTINATION_ID", "env-receiver")
			binding, err = ResolveEventDestination(v, flags, role)
			require.NoError(t, err)
			require.Equal(t, "env-receiver", binding.DestinationID)
			require.NoError(t, flags.Set("event-destination-id", "flag-receiver"))
			binding, err = ResolveEventDestination(v, flags, role)
			require.NoError(t, err)
			require.Equal(t, "flag-receiver", binding.DestinationID)
			require.Equal(t, expected.AuthoritySPKIFingerprint, binding.AuthoritySPKIFingerprint)
			id, err := ResolveEventIngressDestination(v, flags, role)
			require.NoError(t, err)
			require.Equal(t, "local-receiver", id)
			t.Setenv(env+"INGRESS_DESTINATION_ID", "env-local")
			id, err = ResolveEventIngressDestination(v, flags, role)
			require.NoError(t, err)
			require.Equal(t, "env-local", id)
			require.NoError(t, flags.Set("event-ingress-destination-id", "flag-local"))
			id, err = ResolveEventIngressDestination(v, flags, role)
			require.NoError(t, err)
			require.Equal(t, "flag-local", id)
		})
	}
}

func TestEventDestinationRejectsPartialNonStringAndUntransmittableSettings(t *testing.T) {
	trust, _ := fixture.Config(t)
	for _, values := range []map[string]any{
		{"destination_id": "receiver"},
		{"trusted_cert": trust.TrustedCertFile},
		{"destination_id": 123, "trusted_cert": trust.TrustedCertFile},
		{"destination_id": "récepteur", "trusted_cert": trust.TrustedCertFile},
		{"destination_id": "receiver", "trusted_cert": true},
		{"destination_id": "receiver", "trusted_cert": trust.TrustedCertFile + ".missing"},
	} {
		v := viper.New()
		for key, value := range values {
			v.Set("hunter.events."+key, value)
		}
		_, err := ResolveEventDestination(v, nil, "hunter")
		require.Error(t, err)
	}
	for _, id := range []any{123, "récepteur", "two receivers", "receiver\n"} {
		v := viper.New()
		v.Set("processor.events.ingress.destination_id", id)
		_, err := ResolveEventIngressDestination(v, nil, "processor")
		require.Error(t, err)
	}
}
