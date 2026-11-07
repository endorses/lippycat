//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapGPUAndInterfaceValidationBeforeDebugAndStores(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), filterStoreFlags
	t.Cleanup(func() { *viper.GetViper() = previous; filterStoreFlags = previousFlags })
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, tc := range []struct{ yaml, want string }{
		{"voip_filter:\n    gpu_backend: SECRET-unknown", "gpu_backend"},
		{"voip_filter:\n    gpu_backend: null", "gpu_backend"},
		{"voip_filter:\n    enabled: 1", "enabled"},
		{"voip_filter:\n    gpu_batch_size: -1", "gpu_batch_size"},
		{"interfaces: [eth0, '']", "interfaces"},
		{"interfaces: eth0", "interfaces"},
	} {
		viper.Reset()
		filterStoreFlags = pflag.NewFlagSet("selection", pflag.ContinueOnError)
		filterStoreFlags.String("filter-file", "", "test")
		require.NoError(t, cmdutil.RegisterFilterStoreFlags(filterStoreFlags, viper.GetViper(), "tap"))
		root := filepath.Join(t.TempDir(), "persistent")
		path := filepath.Join(t.TempDir(), "tap.yaml")
		require.NoError(t, os.WriteFile(path, []byte("tap:\n  debug_listen: 0.0.0.0:0\n  "+tc.yaml+"\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		err := TapCmd.PersistentPreRunE(TapCmd, nil)
		require.ErrorContains(t, err, tc.want)
		require.NotContains(t, err.Error(), "SECRET")
		require.NotContains(t, err.Error(), "debug")
		if tc.want == "interfaces" {
			_, err = tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
		} else {
			var runtime *tapRuntime
			runtime, err = newTapRuntime(processor.Config{FilterFile: filepath.Join(root, "filters.yaml")}, "", protocolcatalog.MustLookup("generic"), tapRuntimeHooks{})
			require.Nil(t, runtime)
		}
		require.ErrorContains(t, err, tc.want)
		_, err = os.Stat(root)
		require.ErrorIs(t, err, os.ErrNotExist)
	}
}

func TestTapExplicitCPUSIMDConfigurationRunsApplicationMatcher(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), filterStoreFlags
	t.Cleanup(func() { *viper.GetViper() = previous; filterStoreFlags = previousFlags })
	viper.Reset()
	filterStoreFlags = pflag.NewFlagSet("selection", pflag.ContinueOnError)
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  no_filter_policy: deny\n  voip_filter:\n    enabled: true\n    gpu_backend: cpu-simd\n    gpu_batch_size: 23\n")))
	config, err := resolveTapGPUConfig(protocolcatalog.MustLookup("generic"))
	require.NoError(t, err)
	require.True(t, config.EnableVoIPFilter)
	require.Equal(t, "cpu-simd", config.GPUBackend)
	require.Equal(t, 23, config.GPUBatchSize)
	filter, err := createApplicationFilter(config)
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	require.NoError(t, filter.UpdateFiltersChecked([]*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
	packets := make([]gopacket.Packet, 0, 2)
	for _, name := range []string{"alice", "bob"} {
		packets = append(packets, tapAdmissionPacket(t, "fixture", []byte("INVITE sip:callee@example.test SIP/2.0\r\nFrom: <sip:"+name+"@example.test>;tag=x\r\nTo: <sip:callee@example.test>\r\nCall-ID: "+name+"\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), false).Packet)
	}
	require.Equal(t, []bool{true, false}, filter.MatchBatch(packets))
	for _, protocol := range []string{"dns", "tls", "http", "email", "radius"} {
		_, err := resolveTapGPUConfig(protocolcatalog.MustLookup(protocol))
		require.ErrorContains(t, err, "unsupported by the selected protocol")
	}
	viper.Set("tap.debug_listen", "0.0.0.0:0")
	err = TapCmd.PersistentPreRunE(dnsTapCmd, nil)
	require.ErrorContains(t, err, "unsupported by the selected protocol")
}
