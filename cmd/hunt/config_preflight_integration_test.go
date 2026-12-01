//go:build hunter || all

package hunt

import (
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type hunterPreflightFixture struct {
	command        *cobra.Command
	settings       map[string]any
	paths          []string
	runtimeEntered int
	effective      hunter.Config
	detectorBefore *detector.Detector
}

func setHunterPreflightLeaf(settings map[string]any, key string, value any) {
	path := strings.Split(key, ".")
	for _, part := range path[:len(path)-1] {
		nested, ok := settings[part].(map[string]any)
		if !ok {
			nested = map[string]any{}
			settings[part] = nested
		}
		settings = nested
	}
	settings[path[len(path)-1]] = value
}
func newHunterPreflightFixture(t *testing.T, protocol string) *hunterPreflightFixture {
	t.Helper()
	v, flags := hunterCommonFixture(t)
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
	*viper.GetViper(), eventPolicyFlags = *v, flags
	unset := func(key string) { t.Setenv(key, ""); require.NoError(t, os.Unsetenv(key)) }
	for _, setting := range resourceSettings() {
		unset(setting.Environment)
		var target int
		cmdutil.RegisterCountFlag(flags, &target, setting, "", "test")
	}
	for _, setting := range hunterBooleanSettings() {
		unset(setting.Environment)
		var target bool
		cmdutil.RegisterBoolFlag(flags, &target, setting, "", "test")
	}
	for _, name := range []string{"LIPPYCAT_HUNTER_INSECURE", "LIPPYCAT_HUNTER_TLS_SKIP_VERIFY", "LIPPYCAT_VOIP_PATTERN_ALGORITHM", "LIPPYCAT_VOIP_PATTERN_BUFFER_MB", "LIPPYCAT_PCAP_TIMEOUT_MS", "PCAP_TIMEOUT_MS", "LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES", "LIPPYCAT_HUNTER_FORWARDING_PAYLOAD_BYTES", "LC_PPROF_ADDR"} {
		unset(name)
	}
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	var insecure, skip bool
	cmdutil.RegisterSecurityBoolFlag(flags, &insecure, "insecure", "hunter.insecure", "test")
	cmdutil.RegisterSecurityBoolFlag(flags, &skip, "tls-skip-verify", "hunter.tls.skip_verify", "test")
	flags.String("processor", "", "test")
	require.NoError(t, viper.BindPFlag("hunter.processor_addr", flags.Lookup("processor")))
	root := t.TempDir()
	f := &hunterPreflightFixture{detectorBefore: detector.GetDefaultIfInitialized(), settings: map[string]any{}, paths: []string{filepath.Join(root, "events"), filepath.Join(root, "packets"), filepath.Join(root, "overflow")}}
	for key, value := range map[string]any{"hunter.id": "preflight-edge", "hunter.processor_addr": "127.0.0.1:1", "hunter.insecure": true, "hunter.events.spool.dir": f.paths[0], "hunter.disk_buffer.dir": f.paths[2], "hunter.disk_buffer.enabled": true} {
		setHunterPreflightLeaf(f.settings, key, value)
	}
	name := "hunt"
	if protocol != "generic" {
		name = protocol
	}
	f.command = &cobra.Command{Use: name, SilenceErrors: true, SilenceUsage: true, PersistentPreRunE: HuntCmd.PersistentPreRunE, RunE: func(*cobra.Command, []string) error {
		f.runtimeEntered++
		// Inspect the exact owned runtime candidate at the first post-preflight
		// boundary. Tests stop here rather than opening capture or a persistent store.
		common, err := resolveHunterCommonConfig(viper.GetViper(), eventPolicyFlags)
		if err != nil {
			return err
		}
		f.effective, err = buildHunterConfigChecked(protocolHunterConfigSpec(protocol, common.BPFFilter), common)
		return err
	}}
	f.command.PersistentFlags().AddFlagSet(flags)
	f.command.SetOut(io.Discard)
	f.command.SetErr(io.Discard)
	return f
}
func (f *hunterPreflightFixture) load(t *testing.T) {
	t.Helper()
	raw, err := yaml.Marshal(f.settings)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "selected.yaml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
}
func (f *hunterPreflightFixture) assertNoStores(t *testing.T) {
	t.Helper()
	require.Same(t, f.detectorBefore, detector.GetDefaultIfInitialized(), "preflight must not construct the runtime detector")
	for _, path := range f.paths {
		_, err := os.Stat(path)
		require.ErrorIs(t, err, os.ErrNotExist, "preflight must not initialize persistent stores")
	}
}
func TestHunterCobraPreflightValidOverridesReplaceMalformedLowerLeaves(t *testing.T) {
	for _, source := range []string{"environment over YAML", "CLI over environment and YAML"} {
		for _, setting := range resourceSettings() {
			t.Run(source+"/"+setting.Flag, func(t *testing.T) {
				f := newHunterPreflightFixture(t, "generic")
				setHunterPreflightLeaf(f.settings, setting.Key, map[string]any{"SECRET": []any{false, "malformed"}})
				// A shared processor object belongs to another role; its invalid leaves
				// must not poison an otherwise valid hunter-owned effective snapshot.
				f.settings["processor"] = map[string]any{"listen": []any{"SECRET", false}, "batch_size": -7}
				f.load(t)
				args := []string{}
				if strings.HasPrefix(source, "CLI") {
					t.Setenv(setting.Environment, "SECRET-invalid")
					args = append(args, "--"+setting.Flag+"=23")
				} else {
					t.Setenv(setting.Environment, "23")
				}
				f.command.SetArgs(args)
				require.NoError(t, f.command.Execute())
				require.Equal(t, 1, f.runtimeEntered, "real Cobra preflight must accept selected valid override")
				selected, err := setting.Resolve(viper.GetViper(), eventPolicyFlags)
				require.NoError(t, err)
				require.Equal(t, 23, selected)
				switch setting.Key {
				case bufferSetting.Key:
					require.Equal(t, 23, f.effective.BufferSize)
				case sipSetting.Key:
					require.Equal(t, 23, f.effective.SIPBufferSize)
				case batchSetting.Key:
					require.Equal(t, 23, f.effective.BatchSize)
				case batchQueueSetting.Key:
					require.Equal(t, 23, f.effective.BatchQueueSize)
				case snaplenSetting.Key:
					require.Equal(t, 23, f.effective.Snaplen)
				case batchTimeoutSetting.Key:
					require.Equal(t, 23*time.Millisecond, f.effective.BatchTimeout)
				case slowIntervalSetting.Key:
					require.Equal(t, 23*time.Millisecond, f.effective.SlowInterval)
				case diskBufferSetting.Key:
					require.EqualValues(t, 23*1024*1024, f.effective.DiskBufferMaxSize)
				case pcapBufferSetting.Key:
					require.Equal(t, 23, viper.GetInt(pcapBufferSetting.Key), "live backend reads the validated request")
				default:
					t.Fatal("unasserted effective resource")
				}
				f.assertNoStores(t)
			})
		}
	}
}
func TestHunterCobraPreflightRejectsInvalidSelectionBeforeEffects(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	type rejection struct {
		name, key         string
		value             any
		args              []string
		protocol, want    string
		envName, envValue string
	}
	cases := []rejection{
		{name: "unrelated invalid owned leaf", key: "hunter.batch_queue_size", value: -1, args: []string{"--buffer-size=23"}, want: "hunter.batch_queue_size"},
		{name: "negative batch", key: "hunter.batch_size", value: -1, want: "hunter.batch_size"},
		{name: "negative SIP queue", key: "hunter.sip_buffer_size", value: -1, want: "hunter.sip_buffer_size"},
		{name: "negative batch queue", key: "hunter.batch_queue_size", value: -1, want: "hunter.batch_queue_size"},
		{name: "platform integer overflow", key: "hunter.batch_size", value: strconv.FormatUint(math.MaxUint64, 10), want: "hunter.batch_size"},
		{name: "batch allocation overflow", key: "hunter.batch_size", value: maxInt, want: "hunter.batch_size"},
		{name: "aggregate packet queue overflow", key: "hunter.buffer_size", value: maxInt, want: "aggregate capacity overflows"},
		{name: "queued packet product overflow", key: "hunter.batch_size", value: 1 << 20, want: "queued packet capacity overflows"},
		{name: "unsigned negative flag", args: []string{"--batch-queue-size=-1"}, want: "hunter.batch_queue_size"},
		{name: "unsupported explicit budget", key: "voip.pattern_buffer_mb", value: 64, want: "unsupported"},
		{name: "unsupported protocol capability", key: "hunter.voip_filter.enabled", value: true, protocol: "dns", want: "unsupported by the selected protocol"},
	}
	if strconv.IntSize == 64 {
		cases = append(cases,
			rejection{name: "duration multiplication overflow", key: "hunter.batch_timeout_ms", value: math.MaxInt64/1000000 + 1, want: "representable as a duration"},
			rejection{name: "disk byte multiplication overflow", key: "hunter.disk_buffer.max_mb", value: strconv.FormatUint(math.MaxUint64/(1024*1024)+1, 10), want: "overflows byte capacity"},
		)
	}
	cases = append(cases,
		rejection{name: "negative capacity environment", key: batchQueueSetting.Key, value: 23, envName: batchQueueSetting.Environment, envValue: "-1", want: batchQueueSetting.Key},
		rejection{name: "overflowing selected environment", key: batchSetting.Key, value: 23, envName: batchSetting.Environment, envValue: "18446744073709551616", want: batchSetting.Key},
		rejection{name: "unsupported explicit budget environment", envName: hunterconfig.PatternBufferSetting.Environment, envValue: "64", want: "unsupported"},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			protocol := tc.protocol
			if protocol == "" {
				protocol = "generic"
			}
			f := newHunterPreflightFixture(t, protocol)
			if tc.key != "" {
				setHunterPreflightLeaf(f.settings, tc.key, tc.value)
			}
			if tc.name == "unrelated invalid owned leaf" {
				setHunterPreflightLeaf(f.settings, "hunter.buffer_size", map[string]any{"SECRET": false})
			}
			if tc.name == "queued packet product overflow" {
				setHunterPreflightLeaf(f.settings, "hunter.batch_queue_size", maxInt/(1<<20)+1)
			}
			// A valid but occupied listener detects accidental passage into debug setup;
			// no background pprof owner can survive an unexpected preflight success.
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, listener.Close()) })
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", listener.Addr().String())
			f.load(t)
			if tc.envName != "" {
				t.Setenv(tc.envName, tc.envValue)
			}
			f.command.SetArgs(tc.args)
			err = f.command.Execute()
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "SECRET")
			require.NotContains(t, err.Error(), "pprof", "validation must finish before opening the debug listener")
			require.Zero(t, f.runtimeEntered, "capture and store startup remain behind rejected Cobra preflight")
			f.assertNoStores(t)
			if len(tc.args) == 0 {
				// The direct production runtime command entry also rejects before Hunter.New,
				// capture activation or store construction; this is not only a Cobra guard.
				err = runHuntProtocol(f.command, nil, protocol, "", nil)
				require.ErrorContains(t, err, tc.want)
				require.NotContains(t, err.Error(), "SECRET")
				f.assertNoStores(t)
			}
		})
	}
}
