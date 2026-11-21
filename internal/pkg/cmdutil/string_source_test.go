package cmdutil

import (
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestStringSourcesPreserveTypedPrecedenceAndDetachLists(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	flags := pflag.NewFlagSet("source", pflag.ContinueOnError)
	flags.String("text", "default", "")
	flags.StringSlice("items", []string{"default"}, "")
	scalar := StringSetting{Key: "settings.text", Flag: "text", Environment: "LIPPYCAT_TEST_SOURCE_TEXT", Default: "default"}
	list := StringListSetting{Key: "settings.items", Flag: "items", Environment: "LIPPYCAT_TEST_SOURCE_ITEMS", Default: []string{"default"}}
	value, source, err := scalar.ResolveWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, "default", value)
	require.Equal(t, SourceDefault, source)
	items, source, err := list.ResolveWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, SourceDefault, source)
	items[0] = "changed"
	require.Equal(t, []string{"default"}, list.Default)
	require.NoError(t, v.ReadConfig(strings.NewReader("settings:\n  text: file\n  items: [file]\n")))
	value, source, err = scalar.ResolveWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, "file", value)
	require.Equal(t, SourceViper, source)
	items, source, err = list.ResolveWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"file"}, items)
	require.Equal(t, SourceViper, source)
	t.Setenv(scalar.Environment, "")
	t.Setenv(list.Environment, "environment")
	value, source, err = scalar.ResolveWithSource(v, flags)
	require.NoError(t, err)
	require.Empty(t, value)
	require.Equal(t, SourceEnvironment, source)
	items, source, err = list.ResolveWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{"environment"}, items)
	require.Equal(t, SourceEnvironment, source)
	require.NoError(t, flags.Set("text", "chosen"))
	require.NoError(t, flags.Set("items", ""))
	require.NoError(t, v.ReadConfig(strings.NewReader("settings: false\n")))
	t.Setenv(list.Environment, "")
	value, source, err = scalar.ResolveWithSource(v, flags)
	require.NoError(t, err)
	require.Equal(t, "chosen", value)
	require.Equal(t, SourceFlag, source)
	items, source, err = list.ResolveWithSource(v, flags)
	require.NoError(t, err)
	require.Empty(t, items)
	require.Equal(t, SourceFlag, source)
}
