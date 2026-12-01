package hunterconfig

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tlsPortsFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("tls", pflag.ContinueOnError)
	t.Setenv(TLSPortsSetting.Environment, "")
	require.NoError(t, os.Unsetenv(TLSPortsSetting.Environment))
	flags.String(TLSPortsSetting.Flag, TLSPortsSetting.Default, "")
	require.NoError(t, v.BindPFlag(TLSPortsSetting.Key, flags.Lookup(TLSPortsSetting.Flag)))
	return v, flags
}

func readTLSConfigYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestHunterTLSConfigDefaultsAndSelectedSourcePrecedence(t *testing.T) {
	v, flags := tlsPortsFixture(t)
	ports, source, err := ResolveTLSPorts(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{443}, ports)
	require.Equal(t, cmdutil.SourceDefault, source)
	readTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: '18443, 19443'\n")
	before := v.AllSettings()
	ports, source, err = ResolveTLSPorts(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{18443, 19443}, ports)
	require.Equal(t, cmdutil.SourceViper, source)
	ports[0] = 25
	again, _, err := ResolveTLSPorts(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{18443, 19443}, again)
	require.Equal(t, before, v.AllSettings())
	t.Setenv(TLSPortsSetting.Environment, "20443")
	ports, source, err = ResolveTLSPorts(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{20443}, ports)
	require.Equal(t, cmdutil.SourceEnvironment, source)
	require.NoError(t, flags.Set(TLSPortsSetting.Flag, "21443,22443"))
	ports, source, err = ResolveTLSPorts(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{21443, 22443}, ports)
	require.Equal(t, cmdutil.SourceFlag, source)
	// A valid selected flag must override even an invalid environment source.
	t.Setenv(TLSPortsSetting.Environment, "SECRET-invalid")
	ports, source, err = ResolveTLSPorts(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{21443, 22443}, ports)
	require.Equal(t, cmdutil.SourceFlag, source)
}

func TestHunterTLSConfigRejectsEmptySelectedValuesInsteadOfDefaulting(t *testing.T) {
	for _, source := range []string{"flag", "environment", "file"} {
		t.Run(source, func(t *testing.T) {
			v, flags := tlsPortsFixture(t)
			readTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: '18443'\n")
			switch source {
			case "flag":
				t.Setenv(TLSPortsSetting.Environment, "19443")
				require.NoError(t, flags.Set(TLSPortsSetting.Flag, ""))
			case "environment":
				t.Setenv(TLSPortsSetting.Environment, "")
			case "file":
				readTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: ''\n")
			}
			_, _, err := ResolveTLSPorts(v, flags)
			require.ErrorContains(t, err, TLSPortsSetting.Key)
		})
	}
}

func TestHunterTLSConfigRejectsInvalidSelectedNativeTypes(t *testing.T) {
	for _, raw := range []string{"443", "true", "[]", "{}", "null"} {
		t.Run(raw, func(t *testing.T) {
			v, flags := tlsPortsFixture(t)
			readTLSConfigYAML(t, v, "hunter:\n  tls:\n    ports: "+raw+"\n")
			_, _, err := ResolveTLSPorts(v, flags)
			require.ErrorContains(t, err, TLSPortsSetting.Key+" must be a string")
			t.Setenv(TLSPortsSetting.Environment, "18443")
			ports, source, err := ResolveTLSPorts(v, flags)
			require.NoError(t, err)
			require.Equal(t, []uint16{18443}, ports)
			require.Equal(t, cmdutil.SourceEnvironment, source)
		})
	}
	for _, raw := range []string{"hunter: false\n", "hunter:\n  tls: []\n", "hunter:\n  tls: null\n"} {
		v, flags := tlsPortsFixture(t)
		readTLSConfigYAML(t, v, raw)
		_, _, err := ResolveTLSPorts(v, flags)
		require.ErrorContains(t, err, TLSPortsSetting.Key+" must be a string")
		require.NoError(t, flags.Set(TLSPortsSetting.Flag, "18443"))
		_, _, err = ResolveTLSPorts(v, flags)
		require.NoError(t, err)
	}
}

func TestHunterTLSPortsStrictDecimalDistinctValidation(t *testing.T) {
	for _, raw := range []string{"", " ", "0", "65536", "+443", "-443", "443,", "443,,8443", "443,443", "443,0443", "0x1bb", "443junk", "4 43", "４４３", "443\x00SECRET", strings.Repeat("9", 100), strings.Repeat("1,", 65535) + "2"} {
		_, err := parseTLSPorts(raw)
		require.ErrorContains(t, err, TLSPortsSetting.Key)
		require.NotContains(t, err.Error(), "SECRET")
	}
	got, err := parseTLSPorts(" 00001, 443 ,65535 ")
	require.NoError(t, err)
	require.Equal(t, []uint16{1, 443, 65535}, got)
}
