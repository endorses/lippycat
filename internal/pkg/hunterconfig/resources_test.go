package hunterconfig

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func resourcesViper(t *testing.T) *viper.Viper {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	for _, s := range append(CountSettings(), ReadTimeoutSetting) {
		if s.Environment != "" {
			t.Setenv(s.Environment, "")
			require.NoError(t, os.Unsetenv(s.Environment))
		}
	}
	for _, e := range []string{"LIPPYCAT_PRODUCTION", "LIPPYCAT_HUNTER_INSECURE", "LIPPYCAT_HUNTER_TLS_SKIP_VERIFY", CapturePayloadSetting.Environment, ForwardingPayloadSetting.Environment, EventSpoolBytesSetting.Environment, EventSpoolMaxAgeEnvironment, EventSpoolExhaustionPolicySetting.Environment, ForwardModeSetting.Environment, EventDeliveryProfileSetting.Environment, PacketDeliveryProfileSetting.Environment, PacketAckScopeSetting.Environment, "LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT", "LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS", "LIPPYCAT_HUNTER_FAILOVER_RETRY_INITIAL", "LIPPYCAT_HUNTER_FAILOVER_RETRY_MAX", DiskEnabledSetting.Environment, LegacyReadTimeoutEnvironment, ShutdownDrainTimeoutSetting.Environment, ShutdownTimeoutSetting.Environment} {
		t.Setenv(e, "")
		require.NoError(t, os.Unsetenv(e))
	}
	for _, name := range []string{"MAX_BYTES", "MAX_RECORD_BYTES", "MAX_READ_BYTES", "MAX_AGE", "MAX_RECORDS", "MAX_LOSS_RANGES"} {
		key := "LIPPYCAT_HUNTER_PACKETS_SPOOL_" + name
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	for _, setting := range OfflineReaderSettings.Settings() {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
	}
	for _, e := range []string{OfflinePassesSetting.Environment, OfflinePaceSetting.Environment, PromiscuousSetting.Environment, ESPNullSetting.Environment, ESPHeuristicSetting.Environment, ESPICVSetting.Environment, "LIPPYCAT_HUNTER_NO_FILTER_POLICY"} {
		t.Setenv(e, "")
		require.NoError(t, os.Unsetenv(e))
	}
	for _, setting := range []string{SIPPromotionFlowsSetting.Environment, SIPPromotionIdleSetting.Environment, SIPPortHintsSetting.Environment, SIPPartialHintsSetting.Environment, SIPCleartextPortsSetting.Environment} {
		t.Setenv(setting, "")
		require.NoError(t, os.Unsetenv(setting))
	}
	for _, env := range []string{"LIPPYCAT_VOIP_SIP_RETAINED_PAYLOAD_BYTES", "LIPPYCAT_VOIP_SIP_RETAINED_METADATA_BYTES", PreserveFragmentOriginalsSetting.Environment, PreserveTCPOriginalsSetting.Environment, PreserveFragmentedTCPOriginalsSetting.Environment, PatternAlgorithmSetting.Environment, PatternBufferSetting.Environment} {
		t.Setenv(env, "")
		require.NoError(t, os.Unsetenv(env))
	}
	for _, prefix := range []string{"LIPPYCAT_IPV4_DEFRAG_", "LIPPYCAT_IPV6_DEFRAG_"} {
		for _, suffix := range []string{"MAX_DATAGRAMS", "MAX_FRAGMENTS", "MAX_PAYLOAD_BYTES", "MAX_FRAGMENTS_PER_DATAGRAM", "STALE_AGE", "SWEEP_INTERVAL"} {
			key := prefix + suffix
			t.Setenv(key, "")
			require.NoError(t, os.Unsetenv(key))
		}
	}
	return v
}
func reportResource(t *testing.T, r Report, key string) Resource {
	t.Helper()
	for _, entry := range r.Resources {
		if entry.Key == key {
			return entry
		}
	}
	t.Fatalf("missing %s", key)
	return Resource{}
}
func TestPatternReportUsesExplicitFlagsBeforeEnvironment(t *testing.T) {
	v := resourcesViper(t)
	t.Setenv(PatternAlgorithmSetting.Environment, "linear")
	t.Setenv(PatternBufferSetting.Environment, "128")
	flags := pflag.NewFlagSet("pattern", pflag.ContinueOnError)
	flags.String(PatternAlgorithmSetting.Flag, PatternAlgorithmSetting.Default, "")
	flags.Int(PatternBufferSetting.Flag, PatternBufferSetting.Default, "")
	require.NoError(t, flags.Set(PatternAlgorithmSetting.Flag, "auto"))
	require.NoError(t, flags.Set(PatternBufferSetting.Flag, "64"))
	resources, err := Resolve(v, flags)
	require.NoError(t, err)
	report, err := resources.Report("live")
	require.NoError(t, err)
	algorithm := reportResource(t, report, PatternAlgorithmSetting.Key)
	require.Equal(t, "auto", algorithm.Effective)
	require.Equal(t, cmdutil.SourceFlag, algorithm.Source)
	budget := reportResource(t, report, PatternBufferSetting.Key)
	require.Equal(t, 64, budget.Requested)
	require.Nil(t, budget.Effective)
	require.Equal(t, cmdutil.SourceFlag, budget.Source)
	require.Equal(t, "unsupported", budget.Status)
	_, err = ResolvePatternConfig(v, flags)
	require.ErrorContains(t, err, "unsupported")
}

func TestCommonResourceReportDefaultsAndInheritedRequests(t *testing.T) {
	v := resourcesViper(t)
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  sip_buffer_size: 0\n  batch_queue_size: 0\n  disk_buffer:\n    enabled: true\n    max_mb: 0\npcap_buffer_size: -7\npcap_timeout_ms: 0\n")))
	resolved, err := Resolve(v, nil)
	require.NoError(t, err)
	report, err := resolved.Report("live")
	require.NoError(t, err)
	require.Equal(t, 1, report.Version)
	require.Equal(t, "hunter", report.Role)
	require.Len(t, report.Resources, 77)
	policy := reportResource(t, report, "hunter.filter_policy.mode")
	require.Equal(t, "processor", policy.Effective)
	require.Equal(t, cmdutil.SourceDefault, policy.Source)
	for _, key := range []string{PreserveFragmentOriginalsSetting.Key, PreserveTCPOriginalsSetting.Key, PreserveFragmentedTCPOriginalsSetting.Key} {
		item := reportResource(t, report, key)
		require.Equal(t, false, item.Requested)
		require.Equal(t, cmdutil.SourceDefault, item.Source)
		require.Equal(t, "unsupported", item.Status)
		require.Nil(t, item.Effective)
		require.Nil(t, item.Backend)
	}
	for key, value := range map[string]uint64{sipretentionconfig.PayloadKey: sipretention.DefaultPayloadBytes, sipretentionconfig.MetadataKey: sipretention.DefaultMetadataBytes} {
		item := reportResource(t, report, key)
		require.Equal(t, value, item.Requested)
		require.Equal(t, value, item.Effective)
		require.Equal(t, cmdutil.SourceDefault, item.Source)
	}
	sip := reportResource(t, report, SIPSetting.Key)
	require.Equal(t, 0, sip.Requested)
	require.Equal(t, 10000, sip.Effective)
	require.Equal(t, cmdutil.SourceViper, sip.Source)
	queue := reportResource(t, report, BatchQueueSetting.Key)
	require.Equal(t, 0, queue.Requested)
	require.Equal(t, 1000, queue.Effective)
	kernel := reportResource(t, report, PCAPBufferSetting.Key)
	require.Equal(t, -7, kernel.Requested)
	require.Equal(t, 16<<20, kernel.Effective)
	require.Equal(t, "unavailable", kernel.Backend.Availability)
	timeout := reportResource(t, report, ReadTimeoutSetting.Key)
	require.Equal(t, 0, timeout.Requested)
	require.Equal(t, int64(200), timeout.Effective)
	disk := reportResource(t, report, DiskBufferSetting.Key)
	require.Equal(t, 0, disk.Requested)
	require.Equal(t, uint64(1<<30), disk.Effective)
	require.Equal(t, "MiB", disk.RequestedUnit)
	require.Equal(t, "bytes", disk.Unit)
	require.Equal(t, cmdutil.SourceDefault, reportResource(t, report, BatchSetting.Key).Source)
}
func TestCommonResourceReportOfflineAndDisabledScope(t *testing.T) {
	v := resourcesViper(t)
	r, err := Resolve(v, nil)
	require.NoError(t, err)
	report, err := r.Report("offline")
	require.NoError(t, err)
	for _, key := range []string{SnaplenSetting.Key, PCAPBufferSetting.Key, ReadTimeoutSetting.Key} {
		entry := reportResource(t, report, key)
		require.Equal(t, "inapplicable", entry.Status)
		require.Nil(t, entry.Effective)
	}
	require.Equal(t, "inactive", reportResource(t, report, DiskBufferSetting.Key).Status)
	require.Nil(t, reportResource(t, report, DiskBufferSetting.Key).Effective)
	require.Equal(t, "active", reportResource(t, report, CapturePayloadSetting.Key).Status)
	_, err = r.Report("remote")
	require.Error(t, err)
}
func TestCommonResourceReportOnlyExposesWhitelistedSemanticValues(t *testing.T) {
	v := resourcesViper(t)
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  api_key: credential-never-print\n  unknown:\n    password: secret-never-print\n  disk_buffer:\n    enabled: true\n    max_mb: 3\n  batch_size: 31\n")))
	t.Setenv(BatchSetting.Environment, "41")
	r, err := Resolve(v, nil)
	require.NoError(t, err)
	report, err := r.Report("live")
	require.NoError(t, err)
	require.Equal(t, 41, reportResource(t, report, BatchSetting.Key).Requested)
	require.Equal(t, cmdutil.SourceEnvironment, reportResource(t, report, BatchSetting.Key).Source)
	require.Equal(t, uint64(3<<20), reportResource(t, report, DiskBufferSetting.Key).Effective)
	encoded, err := json.Marshal(report)
	require.NoError(t, err)
	for _, s := range []string{"api_key", "password", "unknown", "credential-never-print", "secret-never-print"} {
		require.NotContains(t, string(encoded), s)
	}
}
func TestCommonResourcesRejectUnsafeArithmeticAndMalformedRequests(t *testing.T) {
	for _, tt := range []struct{ key, value string }{{BatchSetting.Key, "0"}, {BufferSetting.Key, "true"}, {BatchTimeoutSetting.Key, "0"}, {BatchSetting.Key, strconv.Itoa(int(^uint(0) >> 1))}, {PCAPBufferSetting.Key, strconv.FormatInt(math.MaxInt32+1, 10)}, {CapturePayloadSetting.Key, "0"}, {ForwardingPayloadSetting.Key, "1.5"}, {ReadTimeoutSetting.Key, "-1"}, {DiskEnabledSetting.Key, "1"}} {
		t.Run(tt.key, func(t *testing.T) {
			v := resourcesViper(t)
			v.Set(tt.key, tt.value)
			_, err := Resolve(v, nil)
			require.Error(t, err)
		})
	}
}
func TestCommonReadTimeoutPreservesLegacyEnvironmentPrecedence(t *testing.T) {
	v := resourcesViper(t)
	t.Setenv(LegacyReadTimeoutEnvironment, "350")
	r, err := Resolve(v, nil)
	require.NoError(t, err)
	require.Equal(t, 350, r.ReadTimeoutMS)
	t.Setenv(ReadTimeoutSetting.Environment, "0")
	r, err = Resolve(v, nil)
	require.NoError(t, err)
	report, err := r.Report("live")
	require.NoError(t, err)
	entry := reportResource(t, report, ReadTimeoutSetting.Key)
	require.Equal(t, 0, entry.Requested)
	require.Equal(t, int64(200), entry.Effective)
	require.Equal(t, cmdutil.SourceEnvironment, entry.Source)
}

func TestResourceDiagnosticsDoNotMutateViperBindingsOrSettings(t *testing.T) {
	v := resourcesViper(t)
	v.SetDefault(ReadTimeoutSetting.Key, 200)
	before := v.AllSettings()
	t.Setenv(ReadTimeoutSetting.Environment, "350")
	t.Setenv(CapturePayloadSetting.Environment, "12345")
	t.Setenv(ForwardingPayloadSetting.Environment, "23456")
	t.Setenv(BatchSetting.Environment, "41")
	r, err := Resolve(v, nil)
	require.NoError(t, err)
	require.Equal(t, 350, r.ReadTimeoutMS)
	_, err = r.Report("live")
	require.NoError(t, err)
	require.Equal(t, before, v.AllSettings())
	require.Equal(t, 200, v.GetInt(ReadTimeoutSetting.Key))
	require.False(t, v.IsSet(CapturePayloadSetting.Key))
	require.False(t, v.IsSet(ForwardingPayloadSetting.Key))
	require.False(t, v.IsSet(BatchSetting.Key))
	t.Setenv(CapturePayloadSetting.Environment, "credential-not-a-count")
	_, err = Resolve(v, nil)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "credential-not-a-count")
	require.Equal(t, before, v.AllSettings())
}

func TestESPSwitchesUseOnlyCanonicalEnvironment(t *testing.T) {
	v := resourcesViper(t)
	v.AutomaticEnv()
	for _, name := range []string{"ESP_NULL", "ESP_HEURISTIC", "ESP_ICV_SIZE"} {
		t.Setenv(name, "PRIVATE-invalid")
	}
	selected, err := ResolveESP(v, nil)
	require.NoError(t, err)
	require.False(t, selected.Config.Enabled)
	require.Equal(t, -1, selected.Config.ICVSize)
	require.Equal(t, cmdutil.SourceDefault, selected.sources[ESPNullSetting.Key])
	require.Equal(t, cmdutil.SourceDefault, selected.sources[ESPHeuristicSetting.Key])
	require.Equal(t, "PRIVATE-invalid", v.Get(ESPNullSetting.Key), "the caller retains its existing environment prefix")
	v.Set(ESPHeuristicSetting.Key, true)
	selected, err = ResolveESP(v, nil)
	require.NoError(t, err)
	require.True(t, selected.Heuristic)
	require.Equal(t, cmdutil.SourceViper, selected.sources[ESPHeuristicSetting.Key])
	path := filepath.Join(t.TempDir(), "esp.yaml")
	require.NoError(t, os.WriteFile(path, []byte("esp_heuristic: false\nesp_null: true\n"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(v, path))
	selected, err = ResolveESP(v, nil)
	require.NoError(t, err)
	require.True(t, selected.Config.Explicit)
	require.False(t, selected.Heuristic)
	require.Equal(t, cmdutil.SourceConfiguration, selected.sources[ESPHeuristicSetting.Key])
	require.Equal(t, cmdutil.SourceConfiguration, selected.sources[ESPNullSetting.Key])
}

func TestESPReportOwnsStartupFlagSelections(t *testing.T) {
	v := resourcesViper(t)
	flags := pflag.NewFlagSet("capture", pflag.ContinueOnError)
	var explicit, heuristic bool
	var size int
	cmdutil.RegisterBoolFlag(flags, &explicit, ESPNullSetting, "", "")
	cmdutil.RegisterBoolFlag(flags, &heuristic, ESPHeuristicSetting, "", "")
	cmdutil.RegisterCountFlag(flags, &size, ESPICVSetting, "", "")
	t.Setenv(ESPNullSetting.Environment, "true")
	t.Setenv(ESPHeuristicSetting.Environment, "true")
	t.Setenv(ESPICVSetting.Environment, "PRIVATE-invalid")
	require.NoError(t, flags.Set(ESPNullSetting.Flag, "false"))
	require.NoError(t, flags.Set(ESPICVSetting.Flag, "0"))
	selected, err := Resolve(v, flags)
	require.NoError(t, err)
	require.False(t, selected.esp.Config.Explicit)
	require.True(t, selected.esp.Config.Enabled)
	require.Zero(t, selected.esp.Config.ICVSize)
	require.NoError(t, flags.Set(ESPNullSetting.Flag, "true"))
	require.NoError(t, flags.Set(ESPICVSetting.Flag, "16"))
	t.Setenv(ESPHeuristicSetting.Environment, "false")
	for _, source := range []string{"live", "offline"} {
		report, err := selected.Report(source)
		require.NoError(t, err)
		for _, want := range []struct {
			key    string
			value  any
			source cmdutil.SettingSource
		}{
			{ESPNullSetting.Key, false, cmdutil.SourceFlag},
			{ESPHeuristicSetting.Key, true, cmdutil.SourceEnvironment},
			{ESPICVSetting.Key, 0, cmdutil.SourceFlag},
		} {
			row := reportResource(t, report, want.key)
			require.Equal(t, want.value, row.Requested)
			require.Equal(t, want.value, row.Effective)
			require.Equal(t, want.source, row.Source)
			require.Equal(t, "active", row.Status)
			require.Nil(t, row.Backend)
		}
	}
}
func TestForwardingProfileReportOwnsFlagSelections(t *testing.T) {
	v := resourcesViper(t)
	flags := pflag.NewFlagSet("hunt", pflag.ContinueOnError)
	for _, s := range []cmdutil.StringSetting{ForwardModeSetting, PacketDeliveryProfileSetting, EventDeliveryProfileSetting} {
		flags.String(s.Flag, s.Default, "")
		t.Setenv(s.Environment, "PRIVATE_INVALID_ENV")
	}
	require.NoError(t, flags.Set(ForwardModeSetting.Flag, "EVENTS"))
	require.NoError(t, flags.Set(PacketDeliveryProfileSetting.Flag, ""))
	require.NoError(t, flags.Set(EventDeliveryProfileSetting.Flag, "Memory-Only"))
	selected, err := Resolve(v, flags)
	require.NoError(t, err)
	require.NoError(t, flags.Set(ForwardModeSetting.Flag, "packets"))
	require.NoError(t, flags.Set(EventDeliveryProfileSetting.Flag, "reliable"))
	report, err := selected.Report("offline")
	require.NoError(t, err)
	for _, tc := range []struct {
		key, requested string
		effective      any
	}{
		{ForwardModeSetting.Key, "EVENTS", "events"},
		{EventDeliveryProfileSetting.Key, "Memory-Only", "memory_only"},
		{PacketDeliveryProfileSetting.Key, "", nil},
	} {
		row := reportResource(t, report, tc.key)
		require.Equal(t, tc.requested, row.Requested)
		require.Equal(t, tc.effective, row.Effective)
		require.Equal(t, cmdutil.SourceFlag, row.Source)
	}
}

func TestFailoverReportSharesStartupConfigAndFlagPrecedence(t *testing.T) {
	v := resourcesViper(t)
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  failover:\n    attempt_timeout: null\n    reconnect_attempts: null\n")))
	flags := pflag.NewFlagSet("hunt", pflag.ContinueOnError)
	flags.Duration(FailoverAttemptTimeoutFlag, 0, "")
	cmdutil.RegisterCountFlag(flags, new(int), FailoverReconnectAttemptsSetting, "", "")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_ATTEMPT_TIMEOUT", "PRIVATE")
	t.Setenv("LIPPYCAT_HUNTER_FAILOVER_RECONNECT_ATTEMPTS", "PRIVATE")
	require.NoError(t, flags.Set(FailoverAttemptTimeoutFlag, "750ms"))
	require.NoError(t, flags.Set(FailoverReconnectAttemptsSetting.Flag, "000"))
	config, _, err := ResolveFailoverLimits(v, flags)
	require.NoError(t, err)
	r, err := Resolve(v, flags)
	require.NoError(t, err)
	report, err := r.Report("live")
	require.NoError(t, err)
	timeout := reportResource(t, report, FailoverAttemptTimeoutKey)
	require.Equal(t, cmdutil.SourceFlag, timeout.Source)
	require.Equal(t, "750ms", timeout.Requested)
	require.Equal(t, int64(config.AttemptTimeout), timeout.Effective)
	attempts := reportResource(t, report, FailoverReconnectAttemptsSetting.Key)
	require.Equal(t, cmdutil.SourceFlag, attempts.Source)
	require.Equal(t, 0, attempts.Requested)
	require.Equal(t, config.ReconnectAttempts, attempts.Effective)
}
