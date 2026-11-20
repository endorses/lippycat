package cmdutil

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestAccessSelectedSnapshotCannotBeReplacedByViperOverride(t *testing.T) {
	for _, key := range []string{"hunter.destination_access", "hunter.events.destination_access", "processor.events.destination_access", "tap.events.destination_access"} {
		t.Run(key, func(t *testing.T) {
			role, suffix, _ := strings.Cut(key, ".")
			environment := "LIPPYCAT_" + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
			t.Setenv(environment, "")
			require.NoError(t, os.Unsetenv(environment))
			resolve := func(v *viper.Viper) (destinationaccess.Intent, error) {
				if suffix == "destination_access" {
					return ResolvePacketDestinationAccess(v, nil, role)
				}
				return ResolveEventDestinationAccess(v, nil, role)
			}
			file := func(value string) string {
				if suffix == "destination_access" {
					return role + ":\n  destination_access: " + value + "\n"
				}
				return role + ":\n  events:\n    destination_access: " + value + "\n"
			}
			for _, mode := range []destinationaccess.Mode{destinationaccess.Blocked, destinationaccess.Enabled} {
				v := viper.New()
				path := loadPacketAccessFile(t, v, file(string(mode)))
				opposing := destinationaccess.Enabled
				if mode == destinationaccess.Enabled {
					opposing = destinationaccess.Blocked
				}
				v.Set(key, string(opposing))
				intent, err := resolve(v)
				require.NoError(t, err)
				require.Equal(t, destinationaccess.Intent{Mode: mode, Explicit: true}, intent)
				require.NoError(t, os.WriteFile(path, []byte(file(string(opposing))), 0600))
				intent, err = resolve(v)
				require.NoError(t, err)
				require.Equal(t, mode, intent.Mode, "replacement on disk cannot replace selected snapshot")
				require.NoError(t, LoadConfigFile(v, path))
				intent, err = resolve(v)
				require.NoError(t, err)
				require.Equal(t, destinationaccess.Intent{Mode: opposing, Explicit: true}, intent)
			}
			invalidFiles := []string{file("null"), file("[SECRET]"), role + ": null\n", role + ": SECRET\n"}
			// Hunter family shapes are rejected by file alias normalization
			// before the resolver; other roles retain typed resolver validation.
			if suffix != "destination_access" && role != "hunter" {
				invalidFiles = append(invalidFiles, role+":\n  events: null\n", role+":\n  events: [SECRET]\n")
			}
			for _, yaml := range invalidFiles {
				v := viper.New()
				loadPacketAccessFile(t, v, yaml)
				v.Set(key, "enabled")
				_, err := resolve(v)
				require.ErrorContains(t, err, key)
				require.NotContains(t, err.Error(), "SECRET")
				t.Setenv(environment, "blocked")
				intent, err := resolve(v)
				require.NoError(t, err)
				require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, intent)
				require.NoError(t, os.Unsetenv(environment))
			}
			v := viper.New()
			loadPacketAccessFile(t, v, role+":\n  id: edge\n")
			v.Set(key, "enabled")
			intent, err := resolve(v)
			require.NoError(t, err)
			require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Enabled}, intent)
		})
	}
}

func TestEventAccessSelectedSnapshotUsesNormalizedFileAlias(t *testing.T) {
	v := viper.New()
	loadPacketAccessFile(t, v, "events:\n  destination_access: blocked\nhunter:\n  events:\n    fallback_to_packets: false\n")
	v.Set("hunter.events.destination_access", "enabled")
	intent, err := ResolveEventDestinationAccess(v, nil, "hunter")
	require.NoError(t, err)
	require.Equal(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, intent)
}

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

func TestAccessProgrammaticLeafUnderUnrelatedFileParentIsNotExplicit(t *testing.T) {
	for _, event := range []bool{false, true} {
		t.Run(map[bool]string{false: "packet", true: "event"}[event], func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  id: edge\n")))
			key := "hunter.destination_access"
			resolve := func() (destinationaccess.Intent, error) { return ResolvePacketDestinationAccess(v, nil, "hunter") }
			if event {
				key = "hunter.events.destination_access"
				resolve = func() (destinationaccess.Intent, error) { return ResolveEventDestinationAccess(v, nil, "hunter") }
			}
			v.Set(key, "enabled")
			intent, err := resolve()
			require.NoError(t, err)
			require.False(t, intent.Explicit)
			v.Set(key, "blocked")
			_, err = resolve()
			require.Error(t, err, "an untracked override cannot manufacture explicit blocked intent either")
		})
	}
}
