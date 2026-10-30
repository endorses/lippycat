//go:build hunter || all

package hunt

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func resourceSettings() []cmdutil.CountSetting {
	return []cmdutil.CountSetting{snaplenSetting, bufferSetting, sipSetting, batchSetting, batchTimeoutSetting, batchQueueSetting, slowIntervalSetting, pcapBufferSetting, diskBufferSetting}
}

func resourceFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	for _, setting := range resourceSettings() {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
		var target int
		cmdutil.RegisterCountFlag(flags, &target, setting, "", "test")
		require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
		require.NoError(t, v.BindEnv(setting.Key, setting.Environment))
	}
	return v, flags
}

func TestHunterResourceResolutionAcrossEverySource(t *testing.T) {
	v, flags := resourceFixture(t)
	require.NoError(t, v.ReadConfig(strings.NewReader(`
pcap_buffer_size: -1
hunter:
  buffer_size: 21
  sip_buffer_size: 23
  batch_size: 25
  batch_timeout_ms: 75
  batch_queue_size: 27
  slow_interval_ms: 150
  disk_buffer:
    max_mb: 3
`)))
	config, err := resolveHunterResourcesFrom(v, flags, hunter.Config{DiskBufferEnabled: true})
	require.NoError(t, err)
	require.Equal(t, 21, config.BufferSize)
	require.Equal(t, 23, config.SIPBufferSize)
	require.Equal(t, 25, config.BatchSize)
	require.Equal(t, 27, config.BatchQueueSize)
	require.Equal(t, 75*time.Millisecond, config.BatchTimeout)
	require.Equal(t, 150*time.Millisecond, config.SlowInterval)
	require.Equal(t, uint64(3*1024*1024), config.DiskBufferMaxSize)
	for _, setting := range resourceSettings() {
		t.Setenv(setting.Environment, "31")
	}
	config, err = resolveHunterResourcesFrom(v, flags, hunter.Config{DiskBufferEnabled: true})
	require.NoError(t, err)
	require.Equal(t, 31, config.BufferSize)
	require.Equal(t, 31, config.SIPBufferSize)
	require.Equal(t, 31, config.BatchSize)
	require.Equal(t, 31, config.BatchQueueSize)
	require.Equal(t, 31*time.Millisecond, config.BatchTimeout)
	require.Equal(t, 31*time.Millisecond, config.SlowInterval)
	require.Equal(t, uint64(31*1024*1024), config.DiskBufferMaxSize)
	for _, setting := range resourceSettings() {
		require.NoError(t, flags.Set(setting.Flag, "41"))
	}
	require.NoError(t, flags.Set(sipSetting.Flag, "0"))
	require.NoError(t, flags.Set(batchQueueSetting.Flag, "0"))
	require.NoError(t, flags.Set(pcapBufferSetting.Flag, "0"))
	config, err = resolveHunterResourcesFrom(v, flags, hunter.Config{DiskBufferEnabled: true})
	require.NoError(t, err)
	require.Equal(t, 41, config.BufferSize)
	require.Zero(t, config.SIPBufferSize)
	require.Equal(t, 41, config.BatchSize)
	require.Equal(t, 1000, config.BatchQueueSize)
	require.Equal(t, 41*time.Millisecond, config.BatchTimeout)
	require.Equal(t, 41*time.Millisecond, config.SlowInterval)
	require.Equal(t, uint64(41*1024*1024), config.DiskBufferMaxSize)
	require.Zero(t, v.GetInt("pcap_buffer_size"), "live libpcap reads the same resolved CLI sentinel")
}

func TestHunterResourcesRejectInvalidAndOverflowingInputs(t *testing.T) {
	for _, setting := range resourceSettings() {
		t.Run(setting.Flag, func(t *testing.T) {
			v, flags := resourceFixture(t)
			for _, text := range []string{"true", "1.5", "1ms", " 1", "1 ", "18446744073709551616"} {
				t.Setenv(setting.Environment, text)
				_, err := resolveHunterResourcesFrom(v, flags, hunter.Config{})
				require.ErrorContains(t, err, setting.Key)
			}
		})
	}
	for _, setting := range []cmdutil.CountSetting{bufferSetting, batchSetting, batchTimeoutSetting, slowIntervalSetting} {
		t.Run("positive_"+setting.Flag, func(t *testing.T) {
			v, flags := resourceFixture(t)
			require.NoError(t, flags.Set(setting.Flag, "0"))
			_, err := resolveHunterResourcesFrom(v, flags, hunter.Config{})
			require.ErrorContains(t, err, setting.Key)
		})
	}
	if strconv.IntSize == 64 {
		for _, setting := range []cmdutil.CountSetting{batchTimeoutSetting, slowIntervalSetting} {
			t.Run("duration_"+setting.Flag, func(t *testing.T) {
				v, flags := resourceFixture(t)
				t.Setenv(setting.Environment, strconv.FormatInt(math.MaxInt64/int64(time.Millisecond)+1, 10))
				_, err := resolveHunterResourcesFrom(v, flags, hunter.Config{})
				require.ErrorContains(t, err, "representable as a duration")
			})
		}
		t.Run("kernel_C_int", func(t *testing.T) {
			v, flags := resourceFixture(t)
			t.Setenv(pcapBufferSetting.Environment, strconv.FormatInt(math.MaxInt32+1, 10))
			_, err := resolveHunterResourcesFrom(v, flags, hunter.Config{})
			require.ErrorContains(t, err, "libpcap signed 32-bit")
		})
		t.Run("disk_byte_conversion", func(t *testing.T) {
			v, flags := resourceFixture(t)
			t.Setenv(diskBufferSetting.Environment, strconv.FormatUint(math.MaxUint64/(1024*1024)+1, 10))
			_, err := resolveHunterResourcesFrom(v, flags, hunter.Config{DiskBufferEnabled: true})
			require.ErrorContains(t, err, "overflows byte capacity")
		})
	}
}

func TestHunterKernelNonpositiveSentinelIsConsistentAcrossSources(t *testing.T) {
	v, flags := resourceFixture(t)
	require.NoError(t, v.ReadConfig(strings.NewReader("pcap_buffer_size: -7\n")))
	_, err := resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, -7, v.GetInt(pcapBufferSetting.Key))
	t.Setenv(pcapBufferSetting.Environment, "-11")
	_, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, -11, v.GetInt(pcapBufferSetting.Key))
	require.NoError(t, flags.Set(pcapBufferSetting.Flag, "-13"))
	_, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, -13, v.GetInt(pcapBufferSetting.Key))
}

func TestHuntKernelEnvironmentReachesLiveCaptureViperBinding(t *testing.T) {
	flag := HuntCmd.PersistentFlags().Lookup("pcap-buffer-size")
	original, changed := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		require.NoError(t, flag.Value.Set(original))
		flag.Changed = changed
	})
	require.NoError(t, flag.Value.Set(flag.DefValue))
	flag.Changed = false
	t.Setenv("LIPPYCAT_PCAP_BUFFER_SIZE", "33554432")
	_, err := resolveHunterResources(hunter.Config{})
	require.NoError(t, err)
	requested, err := pcapBufferSetting.Resolve(viper.GetViper(), HuntCmd.PersistentFlags())
	require.NoError(t, err)
	require.Equal(t, 33554432, requested)
	// pcaptypes.liveInterface.SetHandle reads this same global Viper key.
	// The environment must affect actual handle activation, beyond validation.
	require.Equal(t, requested, viper.GetInt("pcap_buffer_size"))
	require.NoError(t, HuntCmd.PersistentFlags().Set("pcap-buffer-size", "67108864"))
	requested, err = pcapBufferSetting.Resolve(viper.GetViper(), HuntCmd.PersistentFlags())
	require.NoError(t, err)
	require.Equal(t, 67108864, requested)
	require.Equal(t, requested, viper.GetInt("pcap_buffer_size"))
}

func TestHunterSelectedKernelNullRejectsBeforeRuntime(t *testing.T) {
	v, flags := resourceFixture(t)
	path := filepath.Join(t.TempDir(), "selected.yaml")
	require.NoError(t, os.WriteFile(path, []byte("pcap_buffer_size: null\n"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(v, path))
	_, err := resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.ErrorContains(t, err, "pcap_buffer_size")
	t.Setenv(pcapBufferSetting.Environment, "33554432")
	_, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, 33554432, v.GetInt(pcapBufferSetting.Key))
	require.NoError(t, flags.Set(pcapBufferSetting.Flag, "0"))
	t.Setenv(pcapBufferSetting.Environment, "invalid")
	_, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Zero(t, v.GetInt(pcapBufferSetting.Key))
	// An absent file leaf still selects the legitimate bound default.
	require.NoError(t, os.WriteFile(path, []byte("{}\n"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(v, path))
	flags.Lookup(pcapBufferSetting.Flag).Changed = false
	require.NoError(t, flags.Lookup(pcapBufferSetting.Flag).Value.Set(flags.Lookup(pcapBufferSetting.Flag).DefValue))
	require.NoError(t, os.Unsetenv(pcapBufferSetting.Environment))
	_, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, pcapBufferSetting.Default, v.GetInt(pcapBufferSetting.Key))
}

func TestHunterSnaplenDefaultPrecedenceAndBounds(t *testing.T) {
	v, flags := resourceFixture(t)
	config, err := resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, 262144, config.Snaplen)
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  capture:\n    snaplen: 1\n")))
	config, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, 1, config.Snaplen)
	t.Setenv(snaplenSetting.Environment, "1048576")
	config, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, 1048576, config.Snaplen)
	require.NoError(t, flags.Set("snaplen", "96"))
	config, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
	require.NoError(t, err)
	require.Equal(t, 96, config.Snaplen)
	for _, text := range []string{"0", "1048577"} {
		require.NoError(t, flags.Set("snaplen", text))
		_, err = resolveHunterResourcesFrom(v, flags, hunter.Config{})
		require.ErrorContains(t, err, "hunter.capture.snaplen")
	}
}
