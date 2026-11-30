//go:build tap || all

package tap

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func resolveTapTestSIPStreamConfig() (voip.Config, error) {
	selected, err := resolveTapVoIPConfig(viper.GetViper(), voipTapCmd.Flags())
	if err != nil {
		return voip.Config{}, err
	}
	return tapSIPStreamConfig(selected)
}

func TestTapTCPMaxStreamsConfig(t *testing.T) {
	flag := voipTapCmd.Flags().Lookup("tcp-max-streams")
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
	config, err := resolveTapTestSIPStreamConfig()
	require.NoError(t, err)
	require.Zero(t, config.MaxStreams)

	require.NoError(t, viper.ReadConfig(strings.NewReader("voip:\n  max_streams: 23\n")))
	config, err = resolveTapTestSIPStreamConfig()
	require.NoError(t, err)
	require.Equal(t, 23, config.MaxStreams)
	require.Equal(t, initial.MaxStreams, voip.GetConfig().MaxStreams)

	require.NoError(t, flag.Value.Set("7"))
	flag.Changed = true
	config, err = resolveTapTestSIPStreamConfig()
	require.NoError(t, err)
	require.Equal(t, 7, config.MaxStreams)

	require.NoError(t, flag.Value.Set("0"))
	config, err = resolveTapTestSIPStreamConfig()
	require.NoError(t, err)
	require.Zero(t, config.MaxStreams, "an explicit zero overrides the config file")

	err = voipTapCmd.Flags().Set("tcp-max-streams", "-1")
	require.Error(t, err)
	err = voipTapCmd.FlagErrorFunc()(voipTapCmd, err)
	require.ErrorContains(t, err, "--tcp-max-streams")
	require.ErrorContains(t, err, "reject new TCP SIP streams")
	flag.Changed = false
	require.NoError(t, viper.ReadConfig(strings.NewReader("voip:\n  max_streams: -2\n")))
	_, err = resolveTapTestSIPStreamConfig()
	require.ErrorContains(t, err, "voip.max_streams")
}

func TestTapResolvedTCPMaxStreamsLimitsFactory(t *testing.T) {
	flag := voipTapCmd.Flags().Lookup("tcp-max-streams")
	originalValue, originalChanged := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		require.NoError(t, flag.Value.Set(originalValue))
		flag.Changed = originalChanged
		require.NoError(t, viper.ReadConfig(strings.NewReader("{}")))
	})
	require.NoError(t, flag.Value.Set("1"))
	flag.Changed = true
	config, err := resolveTapTestSIPStreamConfig()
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

func TestTapTCPStreamFlagsPrecedenceAndPreflight(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	viper.AutomaticEnv()
	t.Setenv("VOIP.TCP_SIP_IDLE_TIMEOUT", "invalid-bare-env")
	t.Setenv("VOIP.MAX_STREAMS", "invalid-bare-env")
	idle := voipTapCmd.Flags().Lookup(hunterconfig.TCPSIPIdleFlag)
	limit := voipTapCmd.Flags().Lookup(hunterconfig.TCPSIPStreamLimitSetting.Flag)
	for _, f := range []*pflag.Flag{idle, limit} {
		value, changed := f.Value.String(), f.Changed
		t.Cleanup(func() { require.NoError(t, f.Value.Set(value)); f.Changed = changed })
		f.Changed = false
	}
	check := func(wantIdle time.Duration, wantLimit int) {
		t.Helper()
		config, err := resolveTapTestSIPStreamConfig()
		require.NoError(t, err)
		require.Equal(t, wantIdle, config.TCPSIPIdleTimeout)
		require.Equal(t, wantLimit, config.MaxStreams)
	}
	check(voip.DefaultTCPSIPIdleTimeout, 0)
	tapVoIPTestYAML(t, viper.GetViper(), "voip:\n  tcp_sip_idle_timeout: 7s\n  max_streams: 23")
	check(7*time.Second, 23)
	t.Setenv(hunterconfig.TCPSIPIdleEnvironment, "2s")
	t.Setenv(hunterconfig.TCPSIPStreamLimitSetting.Environment, "09")
	check(2*time.Second, 9)
	for _, flag := range []*pflag.Flag{idle, limit} {
		err := voipTapCmd.Flags().Set(flag.Name, "PRIVATE-value")
		require.Error(t, err)
		require.NotContains(t, voipTapCmd.FlagErrorFunc()(voipTapCmd, err).Error(), "PRIVATE-value")
	}
	for _, bad := range []string{"-0s", "0.1ns", "9999999999999999999999s"} {
		require.Error(t, voipTapCmd.Flags().Set(idle.Name, bad))
	}
	for _, bad := range []string{"+1", " 2", "0x10"} {
		require.Error(t, voipTapCmd.Flags().Set(limit.Name, bad))
	}
	t.Setenv(hunterconfig.TCPSIPIdleEnvironment, "PRIVATE-invalid")
	err := TapCmd.PersistentPreRunE(voipTapCmd, nil)
	require.ErrorIs(t, err, hunterconfig.ErrTCPSIPIdle)
	require.NotContains(t, err.Error(), "PRIVATE")
	require.NoError(t, voipTapCmd.Flags().Set(idle.Name, "0"))
	t.Setenv(hunterconfig.TCPSIPStreamLimitSetting.Environment, "PRIVATE-limit")
	err = TapCmd.PersistentPreRunE(voipTapCmd, nil)
	require.ErrorIs(t, err, hunterconfig.ErrTCPSIPStreamLimit)
	require.NotContains(t, err.Error(), "PRIVATE")
	require.NoError(t, voipTapCmd.Flags().Set(limit.Name, "0"))
	check(voip.DefaultTCPSIPIdleTimeout, 0)
}

func TestTapConfiguredPartialSIPReaderExpiresOnLiveFactory(t *testing.T) {
	command := &cobra.Command{}
	command.Flags().AddFlagSet(tapVoIPTestFlags())
	old := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = old })
	*viper.GetViper() = *viper.New()
	t.Setenv(hunterconfig.TCPSIPIdleEnvironment, "10ms")
	require.NoError(t, prepareTapVoIPCommand(command))
	t.Setenv(hunterconfig.TCPSIPIdleEnvironment, "2h")
	selected, err := tapVoIPCommandConfig(command)
	require.NoError(t, err)
	stream, err := tapSIPStreamConfig(selected)
	require.NoError(t, err)
	require.Equal(t, 10*time.Millisecond, stream.TCPSIPIdleTimeout)
	pc := voipprocessor.DefaultConfig()
	pc.ApplicationFilter = tapAdmissionFilter{}
	open := func() *tapVoIPRouting {
		t.Helper()
		routing, err := newTapVoIPRouting(pc, stream, 1, nil, time.Second, []string{"port0"})
		require.NoError(t, err)
		t.Cleanup(routing.Close)
		routing.Start(t.Context())
		return routing
	}
	live, file := open(), open()
	msg := tapPolicyInvite("partial-invite")
	cut := len(msg) / 2
	at := time.Now()
	assemble := func(routing *tapVoIPRouting, path string, offset int, data []byte) {
		t.Helper()
		info := tapTCPPacket(t, "port0", 1+uint32(offset), data, at)
		info.SourcePath = path
		require.True(t, routing.AssemblePacket(info))
	}
	assemble(file, "replay.pcap", 0, msg[:cut])
	join, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	require.NoError(t, file.engines[0].DrainCapture(join))
	before := voip.GetTCPStreamMetrics().StreamsTimedOut
	assemble(live, "", 0, msg[:cut])
	require.Eventually(t, func() bool {
		return voip.GetTCPStreamMetrics().StreamsTimedOut > before
	}, time.Second, time.Millisecond)
	assemble(live, "", cut, msg[cut:])
	assemble(file, "replay.pcap", cut, msg[cut:])
	require.NoError(t, live.FinishCapture(t.Context()))
	require.NoError(t, file.FinishCapture(t.Context()))
	require.Empty(t, live.injection)
	require.Len(t, file.injection, 1, "paused replay retained its incomplete message at the same recorded time")
	injected := <-file.injection
	if injected.ReleaseSIPResult != nil {
		defer injected.ReleaseSIPResult()
	}
	require.Equal(t, "partial-invite", injected.Metadata.GetSip().GetCallId())
}
