package cmdutil

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestSelectedFileAliasesComplementWithoutChangingOtherNamespaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, `
voip:
  max_streams: 0
  media_rules:
    enabled: false
events:
  inventory:
    enabled: false
packets:
  delivery_profile: reliable
filter_policy:
  mode: shared
http:
  max_body_size: 100
processor:
  id: central
  events:
    inventory:
      enabled: true
hunter:
  interfaces: [capture0]
  voip:
    signalling_policy: matched
    media_rules:
      max_endpoints: 0
  events:
    delivery_profile: reliable
  packets:
    spool:
      max_bytes: 0
  filter_policy:
    startup: wait
  http:
    max_body_size: 200
`)
	v := viper.New()
	require.NoError(t, LoadConfigFile(v, path))
	for _, family := range []string{"voip", "events", "packets", "filter_policy"} {
		require.Equal(t, v.Get(family), v.Get("hunter."+family), family)
	}
	require.Zero(t, v.GetInt("hunter.voip.max_streams"))
	require.False(t, v.GetBool("hunter.voip.media_rules.enabled"))
	require.Equal(t, "matched", v.GetString("voip.signalling_policy"))
	require.Equal(t, "reliable", v.GetString("events.delivery_profile"))
	require.Zero(t, v.GetInt("packets.spool.max_bytes"))
	require.Equal(t, "shared", v.GetString("hunter.filter_policy.mode"))
	require.Equal(t, "wait", v.GetString("filter_policy.startup"))
	require.Equal(t, 100, v.GetInt("http.max_body_size"))
	require.Equal(t, 200, v.GetInt("hunter.http.max_body_size"))
	require.Equal(t, "central", v.GetString("processor.id"))
	require.True(t, v.GetBool("processor.events.inventory.enabled"))
	require.Equal(t, []string{"capture0"}, v.GetStringSlice("hunter.interfaces"))
}

func TestSelectedFileAliasesAcceptIdenticalTypedLeaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, `
voip: {}
events:
  enabled: false
  count: 0
  text: "0"
  optional: null
  records: [{name: alpha, enabled: false}, {name: beta}]
hunter:
  voip: {}
  events:
    enabled: false
    count: 0
    text: "0"
    optional: null
    records: [{enabled: false, name: alpha}, {name: beta}]
`)
	v := viper.New()
	require.NoError(t, LoadConfigFile(v, path))
	require.False(t, v.GetBool("hunter.events.enabled"))
	require.IsType(t, 0, v.Get("events.count"))
	require.IsType(t, "", v.Get("hunter.events.text"))
	require.True(t, SelectedConfigExplicitlyNull(v, "events.optional"))
	require.True(t, SelectedConfigExplicitlyNull(v, "hunter.events.optional"))
	require.Len(t, v.Get("events.records"), 2)
	require.Equal(t, v.Get("events.records"), v.Get("hunter.events.records"))
}

func TestSelectedFileAliasFailureDoesNotPublishPartialConfiguration(t *testing.T) {
	v := viper.New()
	previous := filepath.Join(t.TempDir(), "previous.yaml")
	writeConfiguration(t, previous, "chosen: previous\nevents:\n  optional: null\n")
	require.NoError(t, LoadConfigFile(v, previous))
	for name, conflict := range map[string]string{
		"value": "mode: SENSITIVE_ROOT\nhunter:\n  filter_policy:\n    mode: SENSITIVE_HUNTER\n",
		"type":  "mode: 1\nhunter:\n  filter_policy:\n    mode: \"1\"\n",
		"list":  "mode: [1, 2]\nhunter:\n  filter_policy:\n    mode: [2, 1]\n",
		"shape": "mode: {field: SENSITIVE_ROOT}\nhunter:\n  filter_policy:\n    mode: SENSITIVE_HUNTER\n",
		"null":  "mode: null\nhunter:\n  filter_policy:\n    mode: false\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "invalid.yaml")
			// The late family fails after earlier candidates were successfully merged.
			writeConfiguration(t, path, "voip:\n  max_streams: 21\nchosen: replacement\nfilter_policy:\n  "+conflict)
			err := LoadConfigFile(v, path)
			require.ErrorContains(t, err, "filter_policy.mode")
			require.NotContains(t, err.Error(), "SENSITIVE")
			require.Equal(t, previous, v.ConfigFileUsed())
			require.Equal(t, "previous", v.GetString("chosen"))
			require.False(t, v.InConfig("voip.max_streams"))
			require.True(t, SelectedConfigExplicitlyNull(v, "hunter.events.optional"))
		})
	}
}

func TestSelectedFileAliasSectionsRejectNonObjects(t *testing.T) {
	for _, family := range []string{"voip", "events", "packets", "filter_policy"} {
		for index, value := range []string{"null", "false", "0", "SENSITIVE", "[]"} {
			for _, nested := range []bool{false, true} {
				t.Run(family+"/"+strconv.Itoa(index)+"/"+map[bool]string{false: "root", true: "hunter"}[nested], func(t *testing.T) {
					contents := family + ": " + value + "\n"
					if nested {
						contents = "hunter:\n  " + contents
					}
					path := filepath.Join(t.TempDir(), "invalid.yaml")
					writeConfiguration(t, path, contents)
					v := viper.New()
					err := LoadConfigFile(v, path)
					require.ErrorContains(t, err, family)
					require.ErrorContains(t, err, "object")
					require.NotContains(t, err.Error(), "SENSITIVE")
					require.Empty(t, v.ConfigFileUsed())
				})
			}
		}
	}
	for _, value := range []string{"null", "false", "0", "SENSITIVE", "[]"} {
		path := filepath.Join(t.TempDir(), "invalid.yaml")
		writeConfiguration(t, path, "events: {enabled: false}\nhunter: "+value+"\n")
		err := LoadConfigFile(viper.New(), path)
		require.ErrorContains(t, err, "hunter")
		require.ErrorContains(t, err, "object")
		require.NotContains(t, err.Error(), "SENSITIVE")
	}
}

func TestSelectedFileAliasesPreservePriority(t *testing.T) {
	for _, key := range []string{"voip.max_streams", "hunter.voip.max_streams"} {
		t.Run(key, func(t *testing.T) {
			setting := CountSetting{Key: key, Flag: "streams", Environment: "LIPPYCAT_TEST_FILE_ALIAS_STREAMS", Default: 9}
			t.Setenv(setting.Environment, "")
			require.NoError(t, os.Unsetenv(setting.Environment))
			v := viper.New()
			v.SetDefault(key, 99)
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			var target int
			RegisterCountFlag(flags, &target, setting, "", "test")
			require.NoError(t, v.BindPFlag(key, flags.Lookup(setting.Flag)))
			require.NoError(t, v.BindEnv(key, setting.Environment))
			path := filepath.Join(t.TempDir(), "selected.yaml")
			// Only the other spelling is present in the selected file.
			contents := "voip: {max_streams: 0}\n"
			if key == "voip.max_streams" {
				contents = "hunter: {voip: {max_streams: 0}}\n"
			}
			writeConfiguration(t, path, contents)
			require.NoError(t, LoadConfigFile(v, path))
			value, err := setting.Resolve(v, flags)
			require.NoError(t, err)
			require.Zero(t, value, "file zero must outrank defaults from either source")
			t.Setenv(setting.Environment, "31")
			value, err = setting.Resolve(v, flags)
			require.NoError(t, err)
			require.Equal(t, 31, value)
			require.Equal(t, 31, v.GetInt(key), "file normalization must not use Viper override priority")
			require.NoError(t, flags.Set(setting.Flag, "0"))
			t.Setenv(setting.Environment, "malformed")
			value, err = setting.Resolve(v, flags)
			require.NoError(t, err)
			require.Zero(t, value)
			require.Zero(t, v.GetInt(key))
		})
	}
}

func TestSelectedAliasNullSnapshotSurvivesPathReplacementAndReload(t *testing.T) {
	setting := CountSetting{Key: "hunter.voip.max_streams", Flag: "streams", Environment: "LIPPYCAT_TEST_ALIAS_NULL_STREAMS", Default: 9}
	t.Setenv(setting.Environment, "")
	require.NoError(t, os.Unsetenv(setting.Environment))
	v := viper.New()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	var target int
	RegisterCountFlag(flags, &target, setting, "", "test")
	require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, "voip:\n  max_streams: null\n  nested: null\n")
	require.NoError(t, LoadConfigFile(v, path))
	require.True(t, SelectedConfigExplicitlyNull(v, "hunter.voip.max_streams"))
	require.True(t, SelectedConfigExplicitlyNull(v, "hunter.voip.nested.child"))
	_, err := setting.Resolve(v, flags)
	require.Error(t, err)
	writeConfiguration(t, path, "hunter: {voip: {max_streams: 42}}\n")
	_, err = setting.Resolve(v, flags)
	require.Error(t, err, "the already-read selected bytes remain authoritative")
	t.Setenv(setting.Environment, "0")
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Zero(t, value, "higher-priority environment can override selected null")
	require.NoError(t, LoadConfigFile(v, path))
	require.False(t, SelectedConfigExplicitlyNull(v, "voip.max_streams"))
	require.False(t, SelectedConfigExplicitlyNull(v, "hunter.voip.max_streams"))
	require.Equal(t, 42, v.GetInt("voip.max_streams"))
}

func TestFileAliasPatchDetachesObjectsAndListRecords(t *testing.T) {
	source := viper.New()
	source.SetConfigType("yaml")
	require.NoError(t, source.ReadConfig(strings.NewReader("events: {records: [{name: alpha}]}\nhunter: {events: {inventory: {enabled: false}}}\n")))
	patch, err := hunterFileAliases(source)
	require.NoError(t, err)
	root := patch["events"].(map[string]any)
	root["records"].([]any)[0].(map[string]any)["name"] = "changed"
	root["inventory"].(map[string]any)["enabled"] = true
	nested := patch["hunter"].(map[string]any)["events"].(map[string]any)
	require.Equal(t, "alpha", nested["records"].([]any)[0].(map[string]any)["name"])
	require.False(t, nested["inventory"].(map[string]any)["enabled"].(bool))
	require.Equal(t, "alpha", source.Get("events.records").([]any)[0].(map[string]any)["name"])
	require.False(t, source.GetBool("hunter.events.inventory.enabled"))
	require.False(t, source.InConfig("events.inventory.enabled"))
}

func TestSelectedHunterIdentityFileAliasesPreserveTypeAndOtherKeys(t *testing.T) {
	for _, contents := range []string{
		"hunter:\n  id: edge\n",
		"hunter:\n  hunter_id: edge\n",
		"hunter:\n  id: edge\n  hunter_id: edge\n",
	} {
		v := viper.New()
		path := filepath.Join(t.TempDir(), "selected.yaml")
		writeConfiguration(t, path, contents+"  interfaces: [capture0]\nprocessor: {id: central}\nhttp: {host: untouched}\n")
		require.NoError(t, LoadConfigFile(v, path))
		require.Equal(t, "edge", v.Get("hunter.id"))
		require.Equal(t, "edge", v.Get("hunter.hunter_id"))
		require.Equal(t, []string{"capture0"}, v.GetStringSlice("hunter.interfaces"))
		require.Equal(t, "central", v.Get("processor.id"))
		require.Equal(t, "untouched", v.Get("http.host"))
	}
	for _, value := range []string{"null", "false", "0", `"0"`, "[]", "[one, two]", "{name: value}"} {
		v := viper.New()
		path := filepath.Join(t.TempDir(), "selected.yaml")
		writeConfiguration(t, path, "hunter:\n  id: "+value+"\n  hunter_id: "+value+"\n")
		require.NoError(t, LoadConfigFile(v, path), "same typed malformed scalar definitions are not alias conflicts")
		require.Equal(t, v.Get("hunter.id"), v.Get("hunter.hunter_id"))
		if value == "null" {
			require.True(t, SelectedConfigExplicitlyNull(v, "hunter.id"))
			require.True(t, SelectedConfigExplicitlyNull(v, "hunter.hunter_id"))
		}
	}
	v := viper.New()
	path := filepath.Join(t.TempDir(), "selected.yaml")
	writeConfiguration(t, path, "hunter: {id: null}\n")
	require.NoError(t, LoadConfigFile(v, path))
	require.True(t, SelectedConfigExplicitlyNull(v, "hunter.id"))
	require.True(t, SelectedConfigExplicitlyNull(v, "hunter.hunter_id"))
}

func TestSelectedHunterIdentityAliasConflictsRejectAtomically(t *testing.T) {
	v := viper.New()
	previous := filepath.Join(t.TempDir(), "previous.yaml")
	writeConfiguration(t, previous, "hunter: {id: original}\nevents: {optional: null}\n")
	require.NoError(t, LoadConfigFile(v, previous))
	for _, pair := range [][2]string{{"SECRET_ONE", "SECRET_TWO"}, {"0", `"0"`}, {"null", `""`}, {"false", "0"}, {"[one, two]", "[two, one]"}, {"{field: one}", "{field: two}"}} {
		path := filepath.Join(t.TempDir(), "invalid.yaml")
		writeConfiguration(t, path, "voip: {max_streams: 99}\nhunter:\n  id: "+pair[0]+"\n  hunter_id: "+pair[1]+"\n")
		err := LoadConfigFile(v, path)
		require.ErrorContains(t, err, "hunter.id")
		require.ErrorContains(t, err, "hunter.hunter_id")
		require.NotContains(t, err.Error(), "SECRET")
		require.Equal(t, previous, v.ConfigFileUsed())
		require.Equal(t, "original", v.Get("hunter.id"))
		require.Equal(t, "original", v.Get("hunter.hunter_id"))
		require.False(t, v.InConfig("voip.max_streams"))
		require.True(t, SelectedConfigExplicitlyNull(v, "hunter.events.optional"))
	}
}

func TestHunterIdentityFileAliasDoesNotRaiseItsPriority(t *testing.T) {
	setting := StringSetting{Key: "hunter.hunter_id", Flag: "id", Environment: "LIPPYCAT_TEST_CANONICAL_ID", Default: "default"}
	v, flags := stringFixture(t, setting, "hunter: {id: selected}\n")
	value, err := setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, "selected", value)
	t.Setenv(setting.Environment, "environment")
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, "environment", value)
	require.NoError(t, flags.Set(setting.Flag, ""))
	value, err = setting.Resolve(v, flags)
	require.NoError(t, err)
	require.Empty(t, value)
	// The loader's alias patch never introduces runtime override priority.
	require.Equal(t, "selected", v.GetString("hunter.id"))
}
