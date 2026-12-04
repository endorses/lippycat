//go:build hunter || all

package hunt

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func sipIdleFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v, flags := voipConfigFixture(t)
	flags.Duration(hunterSIPIdleFlag, 0, "")
	require.NoError(t, bindHunterSIPIdleTimeout(v, flags))
	return v, flags
}

func TestHunterSIPIdleTimeoutPriorityAndDefault(t *testing.T) {
	v, flags := sipIdleFixture(t)
	flag := flags.Lookup(hunterSIPIdleFlag)
	wrapped := flag.Value
	require.Equal(t, "duration", flag.Value.Type())
	require.Equal(t, "0", flag.DefValue)
	require.NoError(t, bindHunterSIPIdleTimeout(v, flags))
	require.Same(t, wrapped, flag.Value, "binding twice preserves the original checked wrapper")
	flagDuration, err := flags.GetDuration(hunterSIPIdleFlag)
	require.NoError(t, err)
	require.Zero(t, flagDuration)
	got, err := resolveHunterSIPIdleTimeout(v, flags)
	require.NoError(t, err)
	require.Equal(t, voip.DefaultTCPSIPIdleTimeout, got)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("voip:\n  tcp_sip_idle_timeout: 7s\n")))
	got, err = resolveHunterSIPIdleTimeout(v, flags)
	require.NoError(t, err)
	require.Equal(t, 7*time.Second, got)
	t.Setenv(hunterSIPIdleEnvironment, "3s")
	require.Equal(t, "3s", v.GetString(hunterSIPIdleKey), "fresh Viper explicitly binds the canonical environment")
	got, err = resolveHunterSIPIdleTimeout(v, flags)
	require.NoError(t, err)
	require.Equal(t, 3*time.Second, got)
	require.NoError(t, flags.Set(hunterSIPIdleFlag, "0"))
	got, err = resolveHunterSIPIdleTimeout(v, flags)
	require.NoError(t, err)
	require.Equal(t, voip.DefaultTCPSIPIdleTimeout, got, "explicit CLI zero wins over lower values")
	require.NoError(t, flags.Set(hunterSIPIdleFlag, "2m3s"))
	flagDuration, err = flags.GetDuration(hunterSIPIdleFlag)
	require.NoError(t, err)
	require.Equal(t, 123*time.Second, flagDuration)
	got, err = resolveHunterSIPIdleTimeout(v, flags)
	require.NoError(t, err)
	require.Equal(t, 123*time.Second, got)
	for _, text := range []string{"-1s", "-0s", "0.1ns", "-0.1ns", durationfixture.Overflow(), "17", ""} {
		require.ErrorContains(t, flags.Set(hunterSIPIdleFlag, text), hunterSIPIdleKey)
	}
}

func TestHunterSIPIdleTimeoutRejectsInvalidSourcesBeforeResources(t *testing.T) {
	previous, previousVoIPFlags, previousCommonFlags := *viper.GetViper(), hunterVoIPFlags, eventPolicyFlags
	t.Cleanup(func() {
		*viper.GetViper() = previous
		hunterVoIPFlags = previousVoIPFlags
		eventPolicyFlags = previousCommonFlags
	})
	for _, contents := range []string{
		"voip: null", "voip: []", "voip: wrong",
		"voip:\n  tcp_sip_idle_timeout: null", "voip:\n  tcp_sip_idle_timeout: []", "voip:\n  tcp_sip_idle_timeout: {}",
		"voip:\n  tcp_sip_idle_timeout: 2", "voip:\n  tcp_sip_idle_timeout: true", "voip:\n  tcp_sip_idle_timeout: 0.0",
		"voip:\n  tcp_sip_idle_timeout: -1s", "voip:\n  tcp_sip_idle_timeout: 0.1ns", "voip:\n  tcp_sip_idle_timeout: PRIVATE-bad",
	} {
		t.Run(contents, func(t *testing.T) {
			v, flags := sipIdleFixture(t)
			*viper.GetViper() = *v
			hunterVoIPFlags = flags
			eventPolicyFlags = pflag.NewFlagSet("common", pflag.ContinueOnError)
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
			err := cmdutil.LoadConfigFile(viper.GetViper(), path)
			if err != nil { // Alias object-shape rejection is already before startup.
				require.Contains(t, err.Error(), "voip")
				return
			}
			root := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("hunter.events.spool.dir", filepath.Join(root, "events"))
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			_, err = resolveHunterSIPIdleTimeout(viper.GetViper(), flags)
			require.ErrorContains(t, err, hunterSIPIdleKey)
			require.NotContains(t, err.Error(), "PRIVATE")
			require.ErrorContains(t, HuntCmd.PersistentPreRunE(voipHuntCmd, nil), hunterSIPIdleKey)
			require.ErrorContains(t, runVoIPHunt(voipHuntCmd, nil), hunterSIPIdleKey)
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			// Higher-priority values repair malformed lower leaves.
			t.Setenv(hunterSIPIdleEnvironment, "4s")
			got, err := resolveHunterSIPIdleTimeout(viper.GetViper(), flags)
			require.NoError(t, err)
			require.Equal(t, 4*time.Second, got)
			require.NoError(t, flags.Set(hunterSIPIdleFlag, "0"))
			got, err = resolveHunterSIPIdleTimeout(viper.GetViper(), flags)
			require.NoError(t, err)
			require.Equal(t, voip.DefaultTCPSIPIdleTimeout, got)
		})
	}
	for _, text := range []string{"", "17", "-1s", "-0s", "0.1ns", durationfixture.Overflow(), "PRIVATE-bad"} {
		t.Run("env/"+text, func(t *testing.T) {
			v, flags := sipIdleFixture(t)
			t.Setenv(hunterSIPIdleEnvironment, text)
			_, err := resolveHunterSIPIdleTimeout(v, flags)
			require.ErrorContains(t, err, hunterSIPIdleKey)
			require.NotContains(t, err.Error(), "PRIVATE")
			*viper.GetViper() = *v
			hunterVoIPFlags = flags
			eventPolicyFlags = pflag.NewFlagSet("common", pflag.ContinueOnError)
			root := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("hunter.events.spool.dir", filepath.Join(root, "events"))
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			require.ErrorContains(t, HuntCmd.PersistentPreRunE(voipHuntCmd, nil), hunterSIPIdleKey)
			require.ErrorContains(t, runVoIPHunt(voipHuntCmd, nil), hunterSIPIdleKey)
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.NoError(t, flags.Set(hunterSIPIdleFlag, "0"))
			got, err := resolveHunterSIPIdleTimeout(v, flags)
			require.NoError(t, err)
			require.Equal(t, voip.DefaultTCPSIPIdleTimeout, got)
		})
	}
	for _, text := range []string{"0", "0s", "0m0s", "1ns", "2h3m4s"} {
		v, flags := sipIdleFixture(t)
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader("voip:\n  tcp_sip_idle_timeout: "+text)))
		_, err := resolveHunterSIPIdleTimeout(v, flags)
		require.NoError(t, err, text)
	}
}

func TestHunterSIPIdleTimeoutReachesNativeFactory(t *testing.T) {
	previous := *viper.GetViper()
	flag := voipHuntCmd.Flags().Lookup(hunterSIPIdleFlag)
	originalValue, originalChanged := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		*viper.GetViper() = previous
		require.NoError(t, flag.Value.Set(originalValue))
		flag.Changed = originalChanged
	})
	v := viper.New()
	*viper.GetViper() = *v
	t.Setenv(hunterSIPIdleEnvironment, "10ms")
	flag.Changed = false
	before := *voip.GetConfig()
	config, err := huntSIPStreamConfig(voipHuntCmd)
	require.NoError(t, err)
	require.Equal(t, 10*time.Millisecond, config.TCPSIPIdleTimeout)
	require.Equal(t, before, *voip.GetConfig(), "command resolution leaves process configuration unchanged")
	require.Equal(t, before.EnableStateTCPTimeouts, config.EnableStateTCPTimeouts)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tracker := voip.NewCallTracker()
	defer tracker.Shutdown()
	factory := voip.NewSipStreamFactoryWithConfig(ctx, voip.NewLocalFileHandler(tracker), config, nil)
	defer func() { require.NoError(t, factory.Shutdown()) }()
	active := factory.(interface{ GetActiveGoroutines() int64 })
	stream := factory.New(gopacket.Flow{}, gopacket.Flow{}, &layers.TCP{}, nil)
	require.NotNil(t, stream)
	stream.ReassembledSG(idleSIPChunk{direction: reassembly.TCPDirClientToServer}, nil)
	stream.ReassembledSG(idleSIPChunk{direction: reassembly.TCPDirServerToClient}, nil)
	// The test deadline is only a guard against the old ignored-setting bug;
	// it establishes no performance requirement for capture or established SIP.
	require.Eventually(t, func() bool { return active.GetActiveGoroutines() == 0 }, 2*time.Second, time.Millisecond)
}

// Partial SIP bytes exercise the configured idle timer after the initial-read
// timer; neither direction has completed SIP framing or established retention.
type idleSIPChunk struct{ direction reassembly.TCPFlowDirection }

func (idleSIPChunk) Lengths() (int, int)                  { return len("INVITE sip:"), 0 }
func (idleSIPChunk) Fetch(length int) []byte              { return []byte("INVITE sip:")[:length] }
func (idleSIPChunk) KeepFrom(int)                         {}
func (idleSIPChunk) CaptureInfo(int) gopacket.CaptureInfo { return gopacket.CaptureInfo{} }
func (c idleSIPChunk) Info() (reassembly.TCPFlowDirection, bool, bool, int) {
	return c.direction, true, false, 0
}

func (idleSIPChunk) Stats() reassembly.TCPAssemblyStats { return reassembly.TCPAssemblyStats{} }

func TestHunterSIPStreamReportUsesCommandFlags(t *testing.T) {
	v, flags := sipIdleFixture(t)
	flags.Int(hunterMaxStreams.Flag, 0, "")
	t.Setenv(hunterMaxStreams.Environment, "PRIVATE-env")
	t.Setenv(hunterSIPIdleEnvironment, "PRIVATE-env")
	require.NoError(t, flags.Set(hunterMaxStreams.Flag, "3"))
	require.NoError(t, flags.Set(hunterSIPIdleFlag, "0"))
	limit, err := resolveHunterMaxStreams(v, flags)
	require.NoError(t, err)
	idle, err := resolveHunterSIPIdleTimeout(v, flags)
	require.NoError(t, err)
	resources, err := hunterconfig.ResolveVoIP(v, flags)
	require.NoError(t, err)
	report, err := resources.Report("live")
	require.NoError(t, err)
	require.Equal(t, "voip", report.Protocol)
	found := 0
	for _, row := range report.Resources {
		switch row.Key {
		case hunterMaxStreams.Key:
			require.Equal(t, limit, row.Effective)
		case hunterSIPIdleKey:
			require.Equal(t, "0s", row.Requested)
			require.Equal(t, int64(idle), row.Effective)
		default:
			continue
		}
		found++
		require.Equal(t, cmdutil.SourceFlag, row.Source)
	}
	require.Equal(t, 2, found)
}
