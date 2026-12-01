//go:build tap || all

package tap

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapEventIngressByteLimitsPrecedenceAndWidths(t *testing.T) {
	const minimum = protoadapter.MaxEncodedBatchBytes
	wal, batch := tapEventIngressWALBytes, tapEventIngressBatchBytes
	flags := TapCmd.PersistentFlags()
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	v := viper.GetViper()
	v.AutomaticEnv()
	for _, setting := range []cmdutil.Uint64Setting{wal, batch} {
		flag := flags.Lookup(setting.Flag)
		saved, changed := flag.Value.String(), flag.Changed
		t.Cleanup(func() {
			require.NoError(t, flag.Value.Set(saved))
			flag.Changed = changed
		})
		require.NoError(t, flag.Value.Set(flag.DefValue))
		flag.Changed = false
		require.NoError(t, v.BindPFlag(setting.Key, flag))
		require.NoError(t, v.BindEnv(setting.Key, setting.Environment))
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	require.Equal(t, "int64", flags.Lookup(wal.Flag).Value.Type())
	require.Equal(t, "int", flags.Lookup(batch.Flag).Value.Type())
	require.Equal(t, "1073741824", flags.Lookup(wal.Flag).DefValue)
	require.Equal(t, strconv.Itoa(minimum), flags.Lookup(batch.Flag).DefValue)
	v.SetDefault("tap.forward_mode", "packets")
	v.SetDefault("tap.events.delivery_profile", "memory-only")
	v.SetDefault("tap.events.spool.exhaustion_policy", "drop_oldest")
	v.SetDefault("tap.events.ingress.profile", "memory-only")
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	t.Setenv("TAP.EVENTS.INGRESS.WAL_MAX_BYTES", "1")
	t.Setenv("TAP.EVENTS.INGRESS.MAX_BATCH_BYTES", "1")
	apply := func(wantWAL int64, wantBatch int) {
		t.Helper()
		var c processor.Config
		require.NoError(t, applyTapEventTransportConfig(&c, nil))
		require.Equal(t, wantWAL, c.EventIngressWALMaxBytes)
		require.Equal(t, wantBatch, c.EventIngressMaxBatchBytes)
	}
	write := func(walText, batchText string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		text := fmt.Sprintf("tap:\n  insecure: true\n  debug_listen: 0.0.0.0:0\n  events:\n    ingress:\n      wal_max_bytes: %s\n      max_batch_bytes: %s\n", walText, batchText)
		require.NoError(t, os.WriteFile(path, []byte(text), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
	}
	apply(1<<30, minimum)
	write("0", strconv.Itoa(minimum))
	apply(0, minimum)
	write("123", "8388608")
	apply(123, 8388608)
	t.Setenv(wal.Environment, "0")
	t.Setenv(batch.Environment, strconv.Itoa(minimum))
	apply(0, minimum)
	t.Setenv(wal.Environment, strconv.FormatInt(math.MaxInt64, 10))
	t.Setenv(batch.Environment, strconv.Itoa(math.MaxInt))
	apply(math.MaxInt64, math.MaxInt)
	for _, setting := range []cmdutil.Uint64Setting{wal, batch} {
		for _, invalid := range []string{"", "-1", "+1", "0x400000", "SECRET", strconv.FormatUint(setting.Max+1, 10)} {
			t.Setenv(setting.Environment, invalid)
			err := applyTapEventTransportConfig(&processor.Config{}, nil)
			require.ErrorContains(t, err, setting.Key)
			require.NotContains(t, err.Error(), "SECRET")
			err = flags.Set(setting.Flag, invalid)
			require.Error(t, err)
			err = TapCmd.FlagErrorFunc()(TapCmd, err)
			require.ErrorContains(t, err, setting.Key)
			require.NotContains(t, err.Error(), "SECRET")
			require.False(t, flags.Lookup(setting.Flag).Changed)
		}
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	t.Setenv(wal.Environment, "bad")
	t.Setenv(batch.Environment, "bad")
	require.NoError(t, flags.Set(wal.Flag, "010"))
	require.NoError(t, flags.Set(batch.Flag, "04194304"))
	apply(10, minimum)
	require.NoError(t, flags.Set(wal.Flag, "0"))
	apply(0, minimum)
	for _, setting := range []cmdutil.Uint64Setting{wal, batch} {
		flags.Lookup(setting.Flag).Changed = false
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	for _, tc := range []struct{ walText, batchText, key string }{
		{"true", "4194304", wal.Key}, {"SECRET", "4194304", wal.Key}, {"1.5", "4194304", wal.Key},
		{"null", "4194304", wal.Key}, {"9223372036854775808", "4194304", wal.Key},
		{"0", "4194304.9", batch.Key}, {"0", "true", batch.Key}, {"0", "null", batch.Key},
		{"0", "0", batch.Key}, {"0", "4194303", batch.Key}, {"0", strconv.FormatUint(uint64(math.MaxInt)+1, 10), batch.Key},
	} {
		write(tc.walText, tc.batchText)
		err := applyTapEventTransportConfig(&processor.Config{}, nil)
		require.ErrorContains(t, err, tc.key)
		require.NotContains(t, err.Error(), "SECRET")
		err = TapCmd.PersistentPreRunE(TapCmd, nil)
		require.ErrorContains(t, err, tc.key)
		require.NotContains(t, err.Error(), "debug")
	}
}
