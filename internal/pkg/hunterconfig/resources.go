// Package hunterconfig shares strict common hunter resource selection with
// local diagnostics. It does not open capture, construct a hunter, or inspect
// arbitrary configuration values for output.
package hunterconfig

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/captureconfig"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	SnaplenSetting      = cmdutil.CountSetting{Key: "hunter.capture.snaplen", Flag: "snaplen", Environment: "LIPPYCAT_HUNTER_CAPTURE_SNAPLEN", EnvironmentPrefix: "LIPPYCAT", Default: pcaptypes.DefaultPcapSnapshotLen}
	BufferSetting       = cmdutil.CountSetting{Key: "hunter.buffer_size", Flag: "buffer-size", Environment: "LIPPYCAT_HUNTER_BUFFER_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: 10000}
	SIPSetting          = cmdutil.CountSetting{Key: "hunter.sip_buffer_size", Flag: "sip-buffer-size", Environment: "LIPPYCAT_HUNTER_SIP_BUFFER_SIZE", EnvironmentPrefix: "LIPPYCAT"}
	BatchSetting        = cmdutil.CountSetting{Key: "hunter.batch_size", Flag: "batch-size", Environment: "LIPPYCAT_HUNTER_BATCH_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: 64}
	BatchTimeoutSetting = cmdutil.CountSetting{Key: "hunter.batch_timeout_ms", Flag: "batch-timeout", Environment: "LIPPYCAT_HUNTER_BATCH_TIMEOUT_MS", EnvironmentPrefix: "LIPPYCAT", Default: 100}
	BatchQueueSetting   = cmdutil.CountSetting{Key: "hunter.batch_queue_size", Flag: "batch-queue-size", Environment: "LIPPYCAT_HUNTER_BATCH_QUEUE_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: 1000}
	SlowIntervalSetting = cmdutil.CountSetting{Key: "hunter.slow_interval_ms", Flag: "slow-interval-ms", Environment: "LIPPYCAT_HUNTER_SLOW_INTERVAL_MS", EnvironmentPrefix: "LIPPYCAT", Default: 100}
	PCAPBufferSetting   = cmdutil.CountSetting{Key: "pcap_buffer_size", Flag: "pcap-buffer-size", Environment: "LIPPYCAT_PCAP_BUFFER_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: pcaptypes.DefaultPcapBufferSize, Signed: true}
	DiskBufferSetting   = cmdutil.CountSetting{Key: "hunter.disk_buffer.max_mb", Flag: "disk-buffer-max-mb", Environment: "LIPPYCAT_HUNTER_DISK_BUFFER_MAX_MB", EnvironmentPrefix: "LIPPYCAT", Default: 1024}
)

var ReadTimeoutSetting = cmdutil.CountSetting{Key: "pcap_timeout_ms", Environment: "LIPPYCAT_PCAP_TIMEOUT_MS", Default: pcaptypes.DefaultPcapReadTimeoutMS}

const LegacyReadTimeoutEnvironment = "PCAP_TIMEOUT_MS"

var CapturePayloadSetting = cmdutil.Uint64Setting{Key: "hunter.capture_payload_bytes", Flag: "capture-payload-bytes", Environment: "LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: capture.DefaultInputPayloadBytes}
var ForwardingPayloadSetting = cmdutil.Uint64Setting{Key: "hunter.forwarding_payload_bytes", Environment: "LIPPYCAT_HUNTER_FORWARDING_PAYLOAD_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: payloadbudget.DefaultBytes}
var EventSpoolBytesSetting = cmdutil.Uint64Setting{Key: "hunter.events.spool.max_bytes", Flag: "event-spool-max-bytes", Environment: "LIPPYCAT_HUNTER_EVENTS_SPOOL_MAX_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: 1 << 30}
var EventSpoolExhaustionPolicySetting = cmdutil.StringSetting{Key: "hunter.events.spool.exhaustion_policy", Flag: "event-spool-exhaustion-policy", Environment: "LIPPYCAT_HUNTER_EVENTS_SPOOL_EXHAUSTION_POLICY", EnvironmentPrefix: "LIPPYCAT", Default: "drop_oldest"}
var EventDeliveryProfileSetting = cmdutil.StringSetting{Key: "hunter.events.delivery_profile", Flag: "event-delivery-profile", Environment: "LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE", EnvironmentPrefix: "LIPPYCAT", Default: "reliable"}
var ForwardModeSetting = cmdutil.StringSetting{Key: "hunter.forward_mode", Flag: "forward-mode", Environment: "LIPPYCAT_HUNTER_FORWARD_MODE", EnvironmentPrefix: "LIPPYCAT", Default: "packets"}
var EventFallbackSetting = cmdutil.BoolSetting{Key: "hunter.events.fallback_to_packets", Flag: "event-fallback-to-packets", Environment: "LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS", EnvironmentPrefix: "LIPPYCAT"}
var PromiscuousSetting = cmdutil.BoolSetting{Key: "promiscuous", Flag: "promisc", Environment: "LIPPYCAT_PROMISCUOUS", EnvironmentPrefix: "LIPPYCAT"}
var DiskEnabledSetting = cmdutil.BoolSetting{Key: "hunter.disk_buffer.enabled", Flag: "disk-buffer", Environment: "LIPPYCAT_HUNTER_DISK_BUFFER_ENABLED", EnvironmentPrefix: "LIPPYCAT"}
var OfflineReaderSettings = captureconfig.OfflineReaderSettings{Prefix: "hunter.offline", EnvironmentPrefix: "LIPPYCAT_HUNTER_OFFLINE"}
var OfflinePaceSetting = cmdutil.BoolSetting{Key: "hunter.offline.pace", Flag: "replay-pace", Environment: "LIPPYCAT_HUNTER_OFFLINE_PACE", EnvironmentPrefix: "LIPPYCAT"}
var OfflinePassesSetting = cmdutil.Uint64Setting{Key: "hunter.offline.repeat_count", Flag: "replay-count", Environment: "LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT", EnvironmentPrefix: "LIPPYCAT", Default: 1}
var PreserveFragmentOriginalsSetting = cmdutil.BoolSetting{Key: "hunter.voip.preserve_fragment_originals", Flag: "preserve-fragment-originals", Environment: "LIPPYCAT_HUNTER_VOIP_PRESERVE_FRAGMENT_ORIGINALS", EnvironmentPrefix: "LIPPYCAT"}
var PreserveTCPOriginalsSetting = cmdutil.BoolSetting{Key: "hunter.voip.preserve_tcp_originals", Flag: "preserve-tcp-originals", Environment: "LIPPYCAT_HUNTER_VOIP_PRESERVE_TCP_ORIGINALS", EnvironmentPrefix: "LIPPYCAT"}

type selectedChoice struct{ requested, effective string }

// Resources retains selected semantic requests. Runtime inheritance and unit
// conversion are projected separately by Report, never mistaken for measurement.
type Resources struct {
	eventFallback, eventFallbackRequiresBinding          bool
	tcpSIP                                               *tcpSIPResources
	email                                                *EmailResources
	dns                                                  *DNSResources
	http                                                 *HTTPResources
	radius                                               *radiusconfig.Resources
	tlsPorts                                             []uint16
	BufferSize, SIPBufferSize, BatchSize, BatchQueueSize int
	BatchTimeout, SlowInterval                           time.Duration
	Snaplen, KernelBufferBytes, ReadTimeoutMS, DiskMaxMB int
	CapturePayloadBytes, ForwardingPayloadBytes          uint64
	EventSpoolMaxBytes                                   uint64
	EventSpoolMaxAge                                     time.Duration
	requestedSpoolPolicy, effectiveSpoolPolicy           string
	packetSpool                                          PacketSpoolResources
	forwardMode, eventProfile, packetProfile             selectedChoice
	packetAckScope                                       selectedChoice
	DiskEnabled, Promiscuous                             bool
	transport                                            cmdutil.SecurityTransport
	esp                                                  ESPResolution
	NoFilterPolicy                                       string
	filterPolicyMode                                     string
	liFilterOwner                                        bool
	SIPPriority                                          SIPPriorityResolution
	sipRetention                                         sipretentionconfig.Resolution
	reassembly                                           eventconfig.ReassemblyPolicy
	detector                                             detector.Limits
	gpu                                                  cmdutil.GPUSelectionResolution
	patternAlgorithm                                     gpuaccel.PatternAlgorithm
	patternBufferRequest                                 *int
	failover                                             failover.Config
	Shutdown                                             huntershutdown.Limits
	IPv4Defrag                                           capture.IPv4DefragConfig
	IPv6Defrag                                           capture.IPv6DefragConfig
	OfflineReader                                        capture.OfflineReaderLimits
	OfflinePasses                                        uint32
	OfflinePace                                          bool
	preserveFragmentOriginals                            bool
	preserveTCPOriginals                                 bool
	preserveFragmentedTCPOriginals                       bool
	sources                                              map[string]cmdutil.SettingSource
}

func CountSettings() []cmdutil.CountSetting {
	return []cmdutil.CountSetting{SnaplenSetting, BufferSetting, SIPSetting, BatchSetting, BatchTimeoutSetting, BatchQueueSetting, SlowIntervalSetting, PCAPBufferSetting, DiskBufferSetting}
}
func Bind(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, s := range CountSettings() {
		if flags != nil && flags.Lookup(s.Flag) != nil {
			if err := v.BindPFlag(s.Key, flags.Lookup(s.Flag)); err != nil {
				return fmt.Errorf("bind resource flag %s: %w", s.Flag, err)
			}
		}
		if err := v.BindEnv(s.Key, s.Environment); err != nil {
			return fmt.Errorf("bind resource environment %s: %w", s.Environment, err)
		}
	}
	return nil
}

// ResolveCounts is the startup count projection. Dedicated payload/timeout
// helpers remain separate to preserve existing startup validation order.
func ResolveCounts(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r := Resources{sources: make(map[string]cmdutil.SettingSource)}
	for _, f := range []struct {
		s        cmdutil.CountSetting
		p        *int
		positive bool
	}{
		{BufferSetting, &r.BufferSize, true}, {SIPSetting, &r.SIPBufferSize, false}, {BatchSetting, &r.BatchSize, true}, {BatchQueueSetting, &r.BatchQueueSize, false},
		{SnaplenSetting, &r.Snaplen, true}, {PCAPBufferSetting, &r.KernelBufferBytes, false}, {DiskBufferSetting, &r.DiskMaxMB, false},
	} {
		value, source, err := f.s.ResolveWithSource(v, flags)
		if err != nil {
			return Resources{}, err
		}
		if f.positive && value == 0 {
			return Resources{}, fmt.Errorf("%s must be positive", f.s.Key)
		}
		*f.p = value
		r.sources[f.s.Key] = source
	}
	for _, f := range []struct {
		s cmdutil.CountSetting
		p *time.Duration
	}{{BatchTimeoutSetting, &r.BatchTimeout}, {SlowIntervalSetting, &r.SlowInterval}} {
		value, source, err := f.s.ResolveWithSource(v, flags)
		if err != nil {
			return Resources{}, err
		}
		if value == 0 || int64(value) > math.MaxInt64/int64(time.Millisecond) {
			return Resources{}, fmt.Errorf("%s must be positive milliseconds representable as a duration", f.s.Key)
		}
		*f.p = time.Duration(value) * time.Millisecond
		r.sources[f.s.Key] = source
	}
	if err := pcaptypes.ValidateSnaplen(r.Snaplen); err != nil {
		return Resources{}, fmt.Errorf("%s: %w", SnaplenSetting.Key, err)
	}
	if _, err := pcaptypes.ResolveKernelBufferBytes(r.KernelBufferBytes); err != nil {
		return Resources{}, err
	}
	if uint64(r.DiskMaxMB) > math.MaxUint64/(1024*1024) {
		return Resources{}, fmt.Errorf("hunter.disk_buffer.max_mb overflows byte capacity")
	}
	maximum := int(^uint(0) >> 1)
	sip := r.SIPBufferSize
	if sip == 0 {
		sip = r.BufferSize
	}
	queue := r.BatchQueueSize
	if queue == 0 {
		queue = 1000
	}
	if r.BufferSize > maximum/2 || sip > maximum-2*r.BufferSize {
		return Resources{}, fmt.Errorf("hunter packet buffer aggregate capacity overflows int")
	}
	for _, f := range []struct {
		key   string
		count int
		size  uintptr
	}{{BufferSetting.Key, r.BufferSize, unsafe.Sizeof(capture.PacketInfo{})}, {SIPSetting.Key, sip, unsafe.Sizeof(capture.PacketInfo{})}, {BatchSetting.Key, r.BatchSize, unsafe.Sizeof((*pipeline.PacketEnvelope)(nil))}, {BatchQueueSetting.Key, queue, unsafe.Sizeof((*pipeline.PacketBatch)(nil))}} {
		if f.count > maximum/int(f.size) {
			return Resources{}, fmt.Errorf("%s allocation size overflows int", f.key)
		}
	}
	if queue > maximum/r.BatchSize {
		return Resources{}, fmt.Errorf("hunter queued packet capacity overflows int")
	}
	return r, nil
}
func ResolveReadTimeout(v *viper.Viper) (int, cmdutil.SettingSource, error) {
	s := ReadTimeoutSetting
	if _, present := os.LookupEnv(s.Environment); !present {
		if _, legacy := os.LookupEnv(LegacyReadTimeoutEnvironment); legacy {
			s.Environment = LegacyReadTimeoutEnvironment
		}
	}
	value, source, err := s.ResolveWithSource(v, nil)
	if err != nil {
		return 0, source, err
	}
	if _, err = pcaptypes.ResolveReadTimeout(value); err != nil {
		return 0, source, err
	}
	return value, source, nil
}
func resolvePayload(v *viper.Viper, flags *pflag.FlagSet, s cmdutil.Uint64Setting, description string) (uint64, cmdutil.SettingSource, error) {
	value, source, err := s.ResolveWithSource(v, flags)
	if err != nil {
		return 0, source, err
	}
	if value == 0 {
		return 0, source, fmt.Errorf("%s must be positive %s bytes", s.Key, description)
	}
	return value, source, nil
}
func ResolveCapturePayload(v *viper.Viper, flags *pflag.FlagSet) (uint64, cmdutil.SettingSource, error) {
	return resolvePayload(v, flags, CapturePayloadSetting, "retained input")
}
func ResolveForwardingPayload(v *viper.Viper) (uint64, cmdutil.SettingSource, error) {
	return resolvePayload(v, nil, ForwardingPayloadSetting, "retained queue payload")
}

func NormalizeForwardMode(value string) (string, error) {
	switch strings.ToLower(value) {
	case "", "packets":
		return "packets", nil
	case "events":
		return "events", nil
	default:
		return "", fmt.Errorf("%s has an unsupported value", ForwardModeSetting.Key)
	}
}

// NormalizeEventDeliveryProfile preserves the startup default for an empty
// request and the existing case-insensitive, hyphenated profile spellings.
func NormalizeEventDeliveryProfile(value string) (string, error) {
	switch strings.ReplaceAll(strings.ToLower(value), "-", "_") {
	case "", "reliable":
		return "reliable", nil
	case "memory_only":
		return "memory_only", nil
	default:
		return "", fmt.Errorf("%s has an unsupported value", EventDeliveryProfileSetting.Key)
	}
}

// NormalizeEventSpoolExhaustionPolicy preserves the empty-string default used by hunter startup.
func NormalizeEventSpoolExhaustionPolicy(value string) (string, error) {
	switch policy := strings.ToLower(value); policy {
	case "":
		return EventSpoolExhaustionPolicySetting.Default, nil
	case "drop_oldest", "drop_new":
		return policy, nil
	default:
		return "", fmt.Errorf("%s must be drop_oldest or drop_new", EventSpoolExhaustionPolicySetting.Key)
	}
}

func Resolve(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := ResolveCounts(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.ReadTimeoutMS, r.sources[ReadTimeoutSetting.Key], err = ResolveReadTimeout(v)
	if err != nil {
		return Resources{}, err
	}
	r.CapturePayloadBytes, r.sources[CapturePayloadSetting.Key], err = ResolveCapturePayload(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.ForwardingPayloadBytes, r.sources[ForwardingPayloadSetting.Key], err = ResolveForwardingPayload(v)
	if err != nil {
		return Resources{}, err
	}
	r.reassembly, r.sources[eventconfig.ReassemblyMaxRetainedBytesKey], err = eventconfig.ResolveReassemblyWithSource(v)
	if err != nil {
		return Resources{}, err
	}
	r.gpu, err = cmdutil.ResolveGPUSelectionWithSources(v, flags, "hunter")
	if err != nil {
		return Resources{}, err
	}
	for key, source := range r.gpu.Sources {
		r.sources[key] = source
	}
	r.patternAlgorithm, r.sources[PatternAlgorithmSetting.Key], err = resolvePatternAlgorithm(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.patternBufferRequest, r.sources[PatternBufferSetting.Key] = resolvePatternBufferRequest(v, flags)
	r.EventSpoolMaxBytes, r.sources[EventSpoolBytesSetting.Key], err = EventSpoolBytesSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.EventSpoolMaxAge, r.sources[EventSpoolMaxAgeKey], err = ResolveEventSpoolMaxAge(v, flags)
	if err != nil {
		return Resources{}, err
	}
	policy := EventSpoolExhaustionPolicySetting
	r.requestedSpoolPolicy, r.sources[policy.Key], err = policy.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.effectiveSpoolPolicy, err = NormalizeEventSpoolExhaustionPolicy(r.requestedSpoolPolicy)
	if err != nil {
		return Resources{}, err
	}
	for _, field := range []struct {
		setting   cmdutil.StringSetting
		choice    *selectedChoice
		normalize func(string) (string, error)
	}{
		{ForwardModeSetting, &r.forwardMode, NormalizeForwardMode},
		{PacketDeliveryProfileSetting, &r.packetProfile, NormalizePacketDeliveryProfile},
		{EventDeliveryProfileSetting, &r.eventProfile, NormalizeEventDeliveryProfile},
	} {
		key := field.setting.Key
		field.choice.requested, r.sources[key], err = field.setting.ResolveWithSource(v, flags)
		if err != nil {
			return Resources{}, err
		}
		field.choice.effective, err = field.normalize(field.choice.requested)
		if err != nil {
			return Resources{}, err
		}
	}
	r.eventFallback, r.sources[EventFallbackSetting.Key], err = EventFallbackSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	if r.forwardMode.effective == "events" && r.eventProfile.effective == "memory_only" {
		bound, err := cmdutil.EventDestinationConfigured(v, flags, "hunter")
		if err != nil {
			return Resources{}, err
		}
		access, err := cmdutil.ResolveEventDestinationAccess(v, flags, "hunter")
		if err != nil {
			return Resources{}, err
		}
		r.eventFallbackRequiresBinding = bound || access.Explicit
	}
	r.packetSpool, err = ResolvePacketSpoolResources(v, r.forwardMode.effective, r.packetProfile.effective)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range r.packetSpool.sources {
		r.sources[key] = source
	}
	ackKey := PacketAckScopeSetting.Key
	r.packetAckScope.requested, r.sources[ackKey], err = PacketAckScopeSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.packetAckScope.effective, err = NormalizePacketAckScope(r.packetAckScope.requested, r.packetSpool.active)
	if err != nil {
		return Resources{}, err
	}
	r.Promiscuous, r.sources[PromiscuousSetting.Key], err = PromiscuousSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.preserveFragmentOriginals, r.sources[PreserveFragmentOriginalsSetting.Key], err = PreserveFragmentOriginalsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.preserveTCPOriginals, r.sources[PreserveTCPOriginalsSetting.Key], err = PreserveTCPOriginalsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.preserveFragmentedTCPOriginals, r.sources[PreserveFragmentedTCPOriginalsSetting.Key], err = PreserveFragmentedTCPOriginalsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.esp, err = ResolveESP(v, flags)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range r.esp.sources {
		r.sources[key] = source
	}
	r.NoFilterPolicy, r.sources[NoFilterPolicySetting.Key], err = ResolveNoFilterPolicy(v, flags)
	if err != nil {
		return Resources{}, err
	}
	// Startup selects the entire policy object. A lower-priority mode leaf
	// can still be visible through Viper after a parent override.
	policyConfig, err := filterpolicy.HunterFromViper(v, "hunter")
	if err != nil {
		return Resources{}, fmt.Errorf("invalid hunter.filter_policy configuration")
	}
	r.filterPolicyMode = policyConfig.Mode
	r.liFilterOwner = policyConfig.Owner == "li"
	r.sources["hunter.filter_policy.mode"] = cmdutil.SourceDefault
	if v.IsSet("hunter.filter_policy") {
		r.sources["hunter.filter_policy.mode"] = cmdutil.SourceViper
	}
	r.DiskEnabled, r.sources[DiskEnabledSetting.Key], err = DiskEnabledSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	r.SIPPriority, err = ResolveSIPPriorityWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range r.SIPPriority.Sources {
		r.sources[key] = source
	}
	r.sipRetention, err = sipretentionconfig.Resolve(v)
	if err != nil {
		return Resources{}, err
	}
	r.sources[sipretentionconfig.PayloadKey] = r.sipRetention.PayloadSource
	r.sources[sipretentionconfig.MetadataKey] = r.sipRetention.MetadataSource
	var sources map[string]cmdutil.SettingSource
	r.detector, sources, err = detector.ResolveLimitsWithSource(v)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range sources {
		r.sources[key] = source
	}
	r.IPv4Defrag, sources, err = capture.ResolveIPv4DefragConfigWithSource(v)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range sources {
		r.sources[key] = source
	}
	r.IPv6Defrag, sources, err = capture.ResolveIPv6DefragConfigWithSource(v)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range sources {
		r.sources[key] = source
	}
	r.transport, sources, err = cmdutil.ResolveSecurityTransportWithSources(v, flags, "hunter", false)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range sources {
		r.sources[key] = source
	}
	r.failover, sources, err = ResolveFailoverLimits(v, flags)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range sources {
		r.sources[key] = source
	}
	r.Shutdown, sources, err = ResolveShutdownLimitsWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range sources {
		r.sources[key] = source
	}
	r.OfflineReader, sources, err = OfflineReaderSettings.ResolveLimits(v, flags)
	if err != nil {
		return Resources{}, err
	}
	for key, source := range sources {
		r.sources[key] = source
	}
	// Diagnostics resolve replay options for a hypothetical file source, then
	// report applicability separately. No input paths are required or inspected.
	passes, passSource, err := cmdutil.ResolveOfflinePassCountWithSource(v, flags, OfflinePassesSetting, true)
	if err != nil {
		return Resources{}, err
	}
	r.OfflinePasses = uint32(OfflinePassesSetting.Default)
	if passes != nil {
		r.OfflinePasses = *passes
	}
	r.sources[OfflinePassesSetting.Key] = passSource
	r.OfflinePace, r.sources[OfflinePaceSetting.Key], err = OfflinePaceSetting.ResolveWithSource(v, flags)
	if err != nil {
		return Resources{}, err
	}
	return r, nil
}
