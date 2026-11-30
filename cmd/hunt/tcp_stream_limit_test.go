//go:build hunter || all

package hunt

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHuntTCPMaxStreamsConfig(t *testing.T) {
	flag := voipHuntCmd.Flags().Lookup("tcp-max-streams")
	require.NotNil(t, flag)
	require.Equal(t, "0", flag.DefValue)
	require.Contains(t, flag.Usage, "both directions per slot")
	originalValue, originalChanged := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		require.NoError(t, flag.Value.Set(originalValue))
		flag.Changed = originalChanged
		require.NoError(t, viper.ReadConfig(strings.NewReader("{}")))
	})
	require.NoError(t, flag.Value.Set("0"))
	flag.Changed = false
	viper.SetConfigType("yaml")
	require.NoError(t, viper.ReadConfig(strings.NewReader("{}")))
	initial := *voip.GetConfig()
	config, err := huntSIPStreamConfig(voipHuntCmd)
	require.NoError(t, err)
	require.Zero(t, config.MaxStreams)

	require.NoError(t, viper.ReadConfig(strings.NewReader("voip:\n  max_streams: 23\n")))
	config, err = huntSIPStreamConfig(voipHuntCmd)
	require.NoError(t, err)
	require.Equal(t, 23, config.MaxStreams)
	require.Equal(t, initial.MaxStreams, voip.GetConfig().MaxStreams)

	t.Setenv(hunterMaxStreams.Environment, "010")
	config, err = huntSIPStreamConfig(voipHuntCmd)
	require.NoError(t, err)
	require.Equal(t, 10, config.MaxStreams)

	require.NoError(t, flag.Value.Set("7"))
	flag.Changed = true
	config, err = huntSIPStreamConfig(voipHuntCmd)
	require.NoError(t, err)
	require.Equal(t, 7, config.MaxStreams)

	require.NoError(t, flag.Value.Set("0"))
	config, err = huntSIPStreamConfig(voipHuntCmd)
	require.NoError(t, err)
	require.Zero(t, config.MaxStreams, "an explicit zero overrides the config file")

	for _, bad := range []string{"-1", "+3", " 3", "0x10", "PRIVATE-input", "18446744073709551616"} {
		err := voipHuntCmd.Flags().Set(hunterMaxStreams.Flag, bad)
		require.Error(t, err)
		err = voipHuntCmd.FlagErrorFunc()(voipHuntCmd, err)
		require.ErrorIs(t, err, errHunterMaxStreams)
		require.NotContains(t, err.Error(), "PRIVATE-input")
		require.Zero(t, hunterTCPMaxStreams)
	}

	flag.Changed = false
	t.Setenv(hunterMaxStreams.Environment, "PRIVATE-invalid")
	require.ErrorIs(t, HuntCmd.PersistentPreRunE(voipHuntCmd, nil), errHunterMaxStreams)
	require.ErrorIs(t, runVoIPHunt(voipHuntCmd, nil), errHunterMaxStreams)
}

func TestHunterMaxStreamsSelectedNativeAndEnvironment(t *testing.T) {
	v := viper.New()
	v.AutomaticEnv()
	v.SetConfigType("yaml")
	t.Setenv("VOIP.MAX_STREAMS", "22")
	t.Setenv("LIPPYCAT_VOIP.MAX_STREAMS", "23")
	t.Setenv("VOIP_MAX_STREAMS", "24")
	limit, err := resolveHunterMaxStreams(v, nil)
	require.NoError(t, err)
	require.Zero(t, limit)
	for _, raw := range []string{"0", "'008'", strconv.Itoa(math.MaxInt)} {
		require.NoError(t, v.ReadConfig(strings.NewReader("voip:\n  max_streams: "+raw)))
		limit, err = resolveHunterMaxStreams(v, nil)
		require.NoError(t, err)
		want, err := strconv.Atoi(strings.Trim(raw, "'"))
		require.NoError(t, err)
		require.Equal(t, want, limit)
	}
	for _, raw := range []string{"null", "-1", "'+1'", "' 5'", "'3 '", "false", "1.5", "[]", "{}", "'PRIVATE-value'", "'18446744073709551616'"} {
		require.NoError(t, v.ReadConfig(strings.NewReader("voip:\n  max_streams: "+raw)))
		_, err := resolveHunterMaxStreams(v, nil)
		require.ErrorIs(t, err, errHunterMaxStreams, raw)
	}
	for _, raw := range []string{"", "-1", "+1", "3 ", "0x10", "PRIVATE-env"} {
		t.Setenv(hunterMaxStreams.Environment, raw)
		_, err := resolveHunterMaxStreams(v, nil)
		require.ErrorIs(t, err, errHunterMaxStreams)
	}
	t.Setenv(hunterMaxStreams.Environment, "0")
	limit, err = resolveHunterMaxStreams(v, nil)
	require.NoError(t, err)
	require.Zero(t, limit)
}

func TestHunterMaxStreamsInvalidSelectedFile(t *testing.T) {
	v := viper.New()
	file := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(file, []byte("voip:\n  max_streams: null"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(v, file))
	_, err := resolveHunterMaxStreams(v, nil)
	require.ErrorIs(t, err, errHunterMaxStreams)
	// Direct Viper users can bypass file alias validation of the parent.
	for _, contents := range []string{"voip: PRIVATE-invalid", "voip: []"} {
		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader(contents)))
		_, err := resolveHunterMaxStreams(v, nil)
		require.ErrorIs(t, err, errHunterMaxStreams)
	}
	t.Setenv(hunterMaxStreams.Environment, "31")
	limit, err := resolveHunterMaxStreams(v, nil)
	require.NoError(t, err)
	require.Equal(t, 31, limit)
}

func TestHuntResolvedTCPMaxStreamsLimitsFactory(t *testing.T) {
	flag := voipHuntCmd.Flags().Lookup("tcp-max-streams")
	originalValue, originalChanged := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		require.NoError(t, flag.Value.Set(originalValue))
		flag.Changed = originalChanged
		require.NoError(t, viper.ReadConfig(strings.NewReader("{}")))
	})
	require.NoError(t, flag.Value.Set("1"))
	flag.Changed = true
	config, err := huntSIPStreamConfig(voipHuntCmd)
	require.NoError(t, err)
	tracker := voip.NewCallTracker()
	defer tracker.Shutdown()
	factory := voip.NewSipStreamFactoryWithConfig(context.Background(), voip.NewLocalFileHandler(tracker), config, nil)
	defer func() { require.NoError(t, factory.Shutdown()) }()
	active := factory.(interface{ GetActiveGoroutines() int64 })
	factory.New(gopacket.Flow{}, gopacket.Flow{}, &layers.TCP{}, nil)
	factory.New(gopacket.Flow{}, gopacket.Flow{}, &layers.TCP{}, nil)
	require.EqualValues(t, 1, active.GetActiveGoroutines())
}
