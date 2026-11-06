package cmdutil

import (
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func encodedAliasFile(t *testing.T, extension string, values map[string]any) string {
	t.Helper()
	encoder, err := viper.NewCodecRegistry().Encoder(extension)
	require.NoError(t, err)
	encoded, err := encoder.Encode(values)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "selected."+extension)
	writeConfiguration(t, path, string(encoded))
	return path
}

// Explicit config files use the loader's registered codecs. Exercise their
// actual decoded types rather than assuming every parser returns YAML integers.
func TestSelectedFileAliasesAcrossHierarchicalCodecs(t *testing.T) {
	for _, extension := range []string{"yaml", "yml", "json", "toml"} {
		t.Run(extension, func(t *testing.T) {
			values := map[string]any{"http": map[string]any{"marker": "shared"}, "processor": map[string]any{"events": map[string]any{"marker": "processor"}}}
			hunter := map[string]any{"http": map[string]any{"marker": "hunter"}}
			for _, family := range []string{"voip", "events", "packets", "filter_policy"} {
				values[family] = map[string]any{"branch": map[string]any{"root": "root", "same": false, "zero": 0, "records": []any{map[string]any{"name": "one", "enabled": false}}}}
				hunter[family] = map[string]any{"branch": map[string]any{"nested": "nested", "same": false, "zero": 0, "records": []any{map[string]any{"enabled": false, "name": "one"}}}}
			}
			values["events"].(map[string]any)["spool"] = map[string]any{"dir": "file", "max_age": "3m"}
			hunter["events"].(map[string]any)["spool"] = map[string]any{"max_bytes": 0}
			values["hunter"] = hunter
			v := viper.New()
			// A documented higher-priority override replaces one leaf, retaining the
			// other file leaves and both unrelated HTTP/processor namespaces.
			flags := pflag.NewFlagSet("aliases", pflag.ContinueOnError)
			flags.String("event-spool-dir", "default", "")
			require.NoError(t, v.BindPFlag("hunter.events.spool.dir", flags.Lookup("event-spool-dir")))
			t.Setenv("LIPPYCAT_HUNTER_EVENTS_SPOOL_DIR", "environment")
			require.NoError(t, v.BindEnv("hunter.events.spool.dir", "LIPPYCAT_HUNTER_EVENTS_SPOOL_DIR"))
			require.NoError(t, LoadConfigFile(v, encodedAliasFile(t, extension, values)))
			for _, family := range []string{"voip", "events", "packets", "filter_policy"} {
				require.Equal(t, "root", v.GetString(family+".branch.root"))
				require.Equal(t, "nested", v.GetString(family+".branch.nested"))
				require.Equal(t, "nested", v.GetString("hunter."+family+".branch.nested"))
				require.False(t, v.GetBool("hunter."+family+".branch.same"))
				require.Zero(t, v.GetInt(family+".branch.zero"))
				require.Equal(t, v.Get(family+".branch.records"), v.Get("hunter."+family+".branch.records"))
			}
			require.Equal(t, "environment", v.GetString("hunter.events.spool.dir"))
			require.Equal(t, "file", v.GetString("events.spool.dir"), "file spelling does not add an environment alias")
			require.Equal(t, "3m", v.GetString("hunter.events.spool.max_age"))
			require.Zero(t, v.GetInt("events.spool.max_bytes"))
			require.NoError(t, flags.Set("event-spool-dir", "flag"))
			require.Equal(t, "flag", v.GetString("hunter.events.spool.dir"))
			require.Equal(t, "3m", v.GetString("hunter.events.spool.max_age"))
			require.Equal(t, "shared", v.GetString("http.marker"))
			require.Equal(t, "hunter", v.GetString("hunter.http.marker"))
			require.Equal(t, "processor", v.GetString("processor.events.marker"))
		})
	}
}

func TestSelectedAliasCodecConflictsStopBeforeConfigurationPublication(t *testing.T) {
	for _, extension := range []string{"yaml", "yml", "json", "toml"} {
		for _, pair := range []struct {
			name         string
			root, nested any
		}{{"value", "SECRET_ROOT", "SECRET_HUNTER"}, {"type", 0, "0"}, {"shape", map[string]any{"leaf": "SECRET_ROOT"}, "SECRET_HUNTER"}, {"list", []any{"a", "b"}, []any{"b", "a"}}} {
			t.Run(extension+"/"+pair.name, func(t *testing.T) {
				v := viper.New()
				previous := encodedAliasFile(t, extension, map[string]any{"untouched": "previous", "events": map[string]any{"marker": "previous"}})
				require.NoError(t, LoadConfigFile(v, previous))
				flags := pflag.NewFlagSet("conflict", pflag.ContinueOnError)
				flags.String("override", "default", "")
				require.NoError(t, flags.Set("override", "valid-higher-priority"))
				require.NoError(t, v.BindPFlag("hunter.filter_policy.nested.leaf", flags.Lookup("override")))
				values := map[string]any{"voip": map[string]any{"complement": "candidate"}, "filter_policy": map[string]any{"nested": map[string]any{"leaf": pair.root}}, "hunter": map[string]any{"filter_policy": map[string]any{"nested": map[string]any{"leaf": pair.nested}}}}
				err := LoadConfigFile(v, encodedAliasFile(t, extension, values))
				require.ErrorContains(t, err, "filter_policy.nested.leaf")
				require.NotContains(t, err.Error(), "SECRET")
				require.Equal(t, previous, v.ConfigFileUsed())
				require.Equal(t, "previous", v.GetString("untouched"))
				require.Equal(t, "previous", v.GetString("hunter.events.marker"))
				require.False(t, v.InConfig("voip.complement"))
			})
		}
	}
}

// Dotenv codecs carry flat scalar keys, never section objects. They remain
// usable for unrelated settings, but cannot silently materialize alias maps.
func TestSelectedFlatFileAliasShapesRejectBeforeActivation(t *testing.T) {
	for _, extension := range []string{"dotenv", "env"} {
		for _, family := range []string{"voip", "events", "packets", "filter_policy"} {
			for _, nested := range []bool{false, true} {
				pathKey := family + ".branch.leaf"
				if nested {
					pathKey = "hunter." + pathKey
				}
				t.Run(extension+"/"+pathKey, func(t *testing.T) {
					v := viper.New()
					previous := filepath.Join(t.TempDir(), "accepted."+extension)
					writeConfiguration(t, previous, "UNRELATED=previous\nHTTP.MARKER=shared\nHUNTER.HTTP.MARKER=hunter\nPROCESSOR.EVENTS.MARKER=processor\n")
					require.NoError(t, LoadConfigFile(v, previous))
					require.Equal(t, "shared", v.GetString("http.marker"))
					require.Equal(t, "hunter", v.GetString("hunter.http.marker"))
					require.Equal(t, "processor", v.GetString("processor.events.marker"))
					invalid := filepath.Join(t.TempDir(), "invalid."+extension)
					writeConfiguration(t, invalid, "UNRELATED=replacement\n"+pathKey+"=SECRET_ALIAS_VALUE\n")
					activated := false
					command := &cobra.Command{Use: "probe", SilenceUsage: true, SilenceErrors: true, Run: func(*cobra.Command, []string) { activated = true }}
					command.SetArgs([]string{})
					InstallConfigLoader(command, func() error { return LoadConfigFile(v, invalid) })
					err := command.Execute()
					require.ErrorContains(t, err, "object")
					if nested {
						require.ErrorContains(t, err, "hunter")
					} else {
						require.ErrorContains(t, err, family)
					}
					require.NotContains(t, err.Error(), "SECRET_ALIAS_VALUE")
					require.False(t, activated)
					require.Equal(t, previous, v.ConfigFileUsed())
					require.Equal(t, "previous", v.GetString("unrelated"))
					require.Equal(t, "shared", v.GetString("http.marker"))
					require.Equal(t, "hunter", v.GetString("hunter.http.marker"))
					require.Equal(t, "processor", v.GetString("processor.events.marker"))
				})
			}
		}
	}
}
