package cmdutil

import (
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEventDestinationAccessPresenceAndPrecedence(t *testing.T) {
	for _, role := range []string{"hunter", "processor", "tap"} {
		t.Run(role, func(t *testing.T) {
			v := viper.New()
			key := role + ".events.destination_access"
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			flags.String("event-destination-access", "enabled", "")
			require.NoError(t, v.BindPFlag(key, flags.Lookup("event-destination-access")))
			resolve := func(mode destinationaccess.Mode, explicit bool) {
				t.Helper()
				intent, err := ResolveEventDestinationAccess(v, flags, role)
				require.NoError(t, err)
				require.Equal(t, destinationaccess.Intent{Mode: mode, Explicit: explicit}, intent)
			}
			resolve(destinationaccess.Enabled, false)
			v.SetDefault(key, "enabled")
			resolve(destinationaccess.Enabled, false)
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader(role+":\n  events:\n    destination_access: enabled\n")))
			resolve(destinationaccess.Enabled, true)
			env := "LIPPYCAT_" + strings.ToUpper(role) + "_EVENTS_DESTINATION_ACCESS"
			t.Setenv(env, "blocked")
			resolve(destinationaccess.Blocked, true)
			require.NoError(t, flags.Set("event-destination-access", "enabled"))
			resolve(destinationaccess.Enabled, true)
		})
	}
}

func TestEventDestinationAccessRejectsMalformedSelectedValue(t *testing.T) {
	for _, value := range []string{"null", "true", "123", "[]", "{}", "''", "ENABLED", "' enabled'"} {
		t.Run(value, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("processor:\n  events:\n    destination_access: "+value+"\n")))
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			flags.String("event-destination-access", "enabled", "")
			_, err := ResolveEventDestinationAccess(v, flags, "processor")
			require.Error(t, err)
			t.Setenv("LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ACCESS", "blocked")
			intent, err := ResolveEventDestinationAccess(v, flags, "processor")
			require.NoError(t, err, "selected valid environment overrides malformed lower layer")
			require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, intent)
		})
	}
	for _, value := range []string{"", "Enabled"} {
		t.Setenv("LIPPYCAT_PROCESSOR_EVENTS_DESTINATION_ACCESS", value)
		_, err := ResolveEventDestinationAccess(viper.New(), nil, "processor")
		require.Error(t, err)
	}
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("event-destination-access", "enabled", "")
	require.NoError(t, flags.Set("event-destination-access", "enabled\x00"))
	_, err := ResolveEventDestinationAccess(viper.New(), flags, "processor")
	require.Error(t, err)
}

func TestEventDestinationAccessAmbiguousViperValuesCannotAuthorizeEnable(t *testing.T) {
	v := viper.New()
	v.Set("processor.events.destination_access", "enabled")
	intent, err := ResolveEventDestinationAccess(v, nil, "processor")
	require.NoError(t, err)
	require.False(t, intent.Explicit)
	v = viper.New()
	v.SetDefault("processor.events.destination_access", "blocked")
	_, err = ResolveEventDestinationAccess(v, nil, "processor")
	require.Error(t, err)
}

func TestEventDestinationAccessDefaultCannotOverrideExplicitFileBlock(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("processor:\n  events:\n    destination_access: blocked\n")))
	v.SetDefault("processor.events.destination_access", "enabled")
	intent, err := ResolveEventDestinationAccess(v, nil, "processor")
	require.NoError(t, err)
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, intent)
}
