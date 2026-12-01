//go:build hunter || all

package hunt

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// hunterConfigSpec contains the protocol-specific differences in the otherwise
// common hunter transport configuration.
var eventPolicyFlags *pflag.FlagSet

type hunterConfigSpec struct {
	voIPConfig        *hunterVoIPConfig
	eventReassembly   *eventconfig.ReassemblyPolicy
	httpFlags         *pflag.FlagSet
	protocol          protocolcatalog.Spec
	bpfFilter         string
	voIPMode          bool
	enableVoIPFilter  bool
	useGPUFlag        bool
	includeDiskBuffer bool
}

// protocolHunterConfigSpec adapts a shared protocol registration to the hunter
// topology. Protocol command files only resolve flags and analyzer callbacks.
func protocolHunterConfigSpec(name, bpfFilter string) hunterConfigSpec {
	protocol := protocolcatalog.MustLookup(name)
	return hunterConfigSpec{
		protocol:          protocol,
		bpfFilter:         bpfFilter,
		voIPMode:          protocol.Hunter.VoIPMode,
		enableVoIPFilter:  protocol.Hunter.EnableVoIPFilter,
		useGPUFlag:        protocol.Hunter.UseGPUConfig,
		includeDiskBuffer: protocol.Hunter.IncludeDiskBuffer,
	}
}

func buildHunterConfig(spec hunterConfigSpec) hunter.Config {
	eventconfig.Bind(eventPolicyFlags)
	return buildHunterConfigBase(spec, eventconfig.FromViper(viper.GetViper()))
}

func buildHunterConfigBase(spec hunterConfigSpec, eventPolicy *eventconfig.Config) hunter.Config {
	config := hunter.Config{
		EventAnalysis:              eventPolicy,
		ProcessorAddr:              cmdutil.GetStringConfig("hunter.processor_addr", processorAddr),
		HunterID:                   cmdutil.GetStringConfig("hunter.hunter_id", hunterID),
		APIKey:                     viper.GetString("hunter.api_key"),
		Interfaces:                 cmdutil.GetStringSliceConfig("hunter.interfaces", interfaces),
		BPFFilter:                  spec.bpfFilter,
		BufferSize:                 cmdutil.GetIntConfig("hunter.buffer_size", bufferSize),
		SIPBufferSize:              cmdutil.GetIntConfig("hunter.sip_buffer_size", sipBufferSize),
		BatchSize:                  cmdutil.GetIntConfig("hunter.batch_size", batchSize),
		BatchTimeout:               time.Duration(cmdutil.GetIntConfig("hunter.batch_timeout_ms", batchTimeout)) * time.Millisecond,
		BatchQueueSize:             cmdutil.GetIntConfig("hunter.batch_queue_size", batchQueueSize),
		VoIPMode:                   spec.voIPMode,
		EnableVoIPFilter:           spec.enableVoIPFilter,
		SupportedFilterTypes:       append([]string(nil), spec.protocol.SupportedFilterTypes...),
		NoFilterPolicy:             cmdutil.GetStringConfig("hunter.no_filter_policy", noFilterPolicy),
		TLSEnabled:                 !cmdutil.GetBoolConfig("hunter.insecure", insecureAllowed),
		TLSCertFile:                cmdutil.GetStringConfig("hunter.tls.cert_file", tlsCertFile),
		TLSKeyFile:                 cmdutil.GetStringConfig("hunter.tls.key_file", tlsKeyFile),
		TLSCAFile:                  cmdutil.GetStringConfig("hunter.tls.ca_file", tlsCAFile),
		TLSSkipVerify:              cmdutil.GetBoolConfig("hunter.tls.skip_verify", tlsSkipVerify),
		ForwardMode:                strings.ToLower(viper.GetString("hunter.forward_mode")),
		EventFallbackToPackets:     viper.GetBool("hunter.events.fallback_to_packets"),
		EventDeliveryProfile:       strings.ReplaceAll(strings.ToLower(viper.GetString("hunter.events.delivery_profile")), "-", "_"),
		EventSpoolDir:              viper.GetString("hunter.events.spool.dir"),
		EventSpoolMaxBytes:         viper.GetUint64("hunter.events.spool.max_bytes"),
		EventSpoolMaxAge:           viper.GetDuration("hunter.events.spool.max_age"),
		EventSpoolExhaustionPolicy: strings.ToLower(viper.GetString("hunter.events.spool.exhaustion_policy")),
	}

	if spec.voIPMode {
		config.VoIPSignallingPolicy = viper.GetString("hunter.voip.signalling_policy")
		config.VoIPMediaPolicy = viper.GetString("hunter.voip.media_policy")
	}
	if spec.useGPUFlag {
		gpu := GetGPUConfig()
		config.GPUBackend = gpu.GPUBackend
		config.GPUBatchSize = gpu.GPUBatchSize
		if !spec.enableVoIPFilter {
			config.EnableVoIPFilter = gpu.EnableVoIPFilter
		}
	}
	if spec.includeDiskBuffer {
		config.DiskBufferEnabled = cmdutil.GetBoolConfig("hunter.disk_buffer.enabled", diskBufferEnabled)
		config.DiskBufferDir = cmdutil.GetStringConfig("hunter.disk_buffer.dir", diskBufferDir)
		config.DiskBufferMaxSize = uint64(cmdutil.GetIntConfig("hunter.disk_buffer.max_mb", diskBufferMaxSize)) * 1024 * 1024
	}
	return config
}

func buildHunterConfigChecked(spec hunterConfigSpec, candidates ...hunterCommonConfig) (hunter.Config, error) {
	reassembly := spec.eventReassembly
	if reassembly == nil {
		policy, err := eventconfig.ResolveReassembly(viper.GetViper())
		if err != nil {
			return hunter.Config{}, err
		}
		reassembly = &policy
	}
	var common hunterCommonConfig
	var err error
	if len(candidates) > 0 {
		common = candidates[0]
	} else {
		common, err = resolveHunterCommonConfig(viper.GetViper(), eventPolicyFlags)
		if err != nil {
			return hunter.Config{}, err
		}
	}
	var voipConfig hunterVoIPConfig
	if spec.voIPMode {
		if _, _, err := hunterconfig.ResolveCallExpiration(viper.GetViper(), voip.GetConfig().CallExpirationTime); err != nil {
			return hunter.Config{}, err
		}
		if _, err := resolveHunterSIPIdleTimeout(viper.GetViper(), hunterVoIPFlags); err != nil {
			return hunter.Config{}, err
		}
		if _, err := resolveHunterMaxStreams(viper.GetViper(), hunterVoIPFlags); err != nil {
			return hunter.Config{}, err
		}
		if spec.voIPConfig != nil {
			voipConfig = *spec.voIPConfig
		} else {
			voipConfig, err = resolveHunterVoIPConfig(viper.GetViper(), hunterVoIPFlags)
			if err != nil {
				return hunter.Config{}, err
			}
		}
	}
	security, err := cmdutil.ResolveSecurityTransport(viper.GetViper(), eventPolicyFlags, "hunter", false)
	if err != nil {
		return hunter.Config{}, err
	}
	maxAge, err := resolveHunterEventSpoolMaxAge(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	maxBytes, err := eventSpoolBytesSetting.Resolve(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	booleans, err := resolveHunterBooleans(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	diskDirectory, err := resolveHunterDiskDirectory(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	gpu, explicitGPU, err := resolveGPUConfig(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	eventconfig.Bind(eventPolicyFlags)
	defaultAnalysis := eventconfig.Default()
	defaultAnalysis.Reassembly = reassembly
	config := buildHunterConfigBase(spec, &defaultAnalysis)
	config.CapturePayloadBytes, err = resolveHunterCapturePayload(viper.GetViper())
	if err != nil {
		return hunter.Config{}, err
	}
	config.ForwardingPayloadBytes, err = resolveHunterForwardingPayload(viper.GetViper())
	if err != nil {
		return hunter.Config{}, err
	}
	timeoutMS, err := resolveHunterReadTimeout(viper.GetViper())
	if err != nil {
		return hunter.Config{}, err
	}
	config.ReadTimeoutMS = &timeoutMS
	patternFlags := hunterVoIPFlags
	if !spec.voIPMode {
		patternFlags = nil // Pattern CLI controls belong only to hunt voip.
	}
	config.PreserveFragmentOriginals, err = hunterconfig.PreserveFragmentOriginalsSetting.Resolve(viper.GetViper(), patternFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	config.PreserveTCPOriginals, err = hunterconfig.PreserveTCPOriginalsSetting.Resolve(viper.GetViper(), patternFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	config.PreserveFragmentedTCPOriginals, err = hunterconfig.PreserveFragmentedTCPOriginalsSetting.Resolve(viper.GetViper(), patternFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	config.PatternAlgorithm, err = hunterconfig.ResolvePatternConfig(viper.GetViper(), patternFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	if !spec.useGPUFlag && explicitGPU {
		return hunter.Config{}, fmt.Errorf("hunter.voip_filter settings are unsupported by the selected protocol")
	}
	if spec.useGPUFlag && (consumesGPUConfig || explicitGPU) {
		config.GPUBackend, config.GPUBatchSize = gpu.GPUBackend, gpu.GPUBatchSize
		if !spec.enableVoIPFilter {
			config.EnableVoIPFilter = gpu.EnableVoIPFilter
		}
	}
	common.apply(&config)
	booleans.apply(&config)
	config.EventAnalysis, err = resolveHunterEventAnalysis(viper.GetViper(), eventPolicyFlags, config.EventAnalysis)
	if err != nil {
		return hunter.Config{}, err
	}
	if spec.protocol.Name == "dns" {
		dedicated, err := resolveHunterDNSConfig(viper.GetViper(), hunterDNSConfigFlags)
		if err != nil {
			return hunter.Config{}, err
		}
		if err := validateHunterDNSAnalysisPorts(viper.GetViper(), eventPolicyFlags, dedicated.Ports); err != nil {
			return hunter.Config{}, err
		}
	}
	config.DiskBufferDir = diskDirectory
	config.EventSpoolMaxAge = maxAge
	config.EventSpoolMaxBytes = maxBytes
	config.TLSEnabled, config.TLSSkipVerify = !security.Insecure, security.SkipVerify
	if config.PreserveFragmentOriginals && !config.PreserveTCPOriginals && !config.PreserveFragmentedTCPOriginals {
		if err := hunter.ValidateOfflinePacketDelivery(config); err != nil {
			return hunter.Config{}, fmt.Errorf("%s: %w", hunterconfig.PreserveFragmentOriginalsSetting.Key, err)
		}
	}
	key, err := resolveHunterAPIKey(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	config.APIKey = key
	config.NoFilterPolicy, _, err = hunterconfig.ResolveNoFilterPolicy(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	config.MediaRules, err = cmdutil.ReadMediaRuleSettings(viper.GetViper(), "hunter.voip.media_rules", config.MediaRules)
	if err != nil {
		return hunter.Config{}, err
	}
	if spec.voIPMode {
		config.VoIPInterfaceDomains, err = cmdutil.ReadInterfaceDomains(viper.GetViper(), "hunter.voip.interface_domains")
		if err != nil {
			return hunter.Config{}, err
		}
		if _, err := cmdutil.ReadInterfaceDomains(viper.GetViper(), "hunter.voip.rtp_ebpf.interface_domains"); err != nil {
			return hunter.Config{}, err
		}
		config.VoIPEventUDPOnly = voipConfig.UDPOnly
		config.VoIPSignallingPolicy, config.VoIPMediaPolicy = string(voipConfig.Policies.Signalling), string(voipConfig.Policies.Media)
	}
	config, err = resolveHunterResources(config)
	if err != nil {
		return hunter.Config{}, err
	}
	if len(config.OfflineFiles) > 0 {
		if err := hunterconfig.ValidateEventFallbackRoute(config.ForwardMode, true, config.EventFallbackToPackets); err != nil {
			return hunter.Config{}, err
		}
		// Source selection rejected every explicit live-only setting. These
		// values can therefore only be omitted live defaults.
		config.Interfaces, config.Promiscuous, config.Snaplen = nil, nil, 0
		config.KernelBufferBytes = nil
	}
	endpoints, selection, err := resolveHunterFailover(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return hunter.Config{}, err
	}
	config.FilterPolicy, err = filterpolicy.HunterFromViper(viper.GetViper(), "hunter")
	if err != nil {
		return hunter.Config{}, err
	}
	if err := config.ValidateVoIPEventMode(); err != nil {
		return hunter.Config{}, err
	}
	spoolResources, err := hunterconfig.ResolvePacketSpoolResources(viper.GetViper(), common.ForwardMode, common.PacketDeliveryProfile)
	if err != nil {
		return hunter.Config{}, err
	}
	config.Packets, err = resolveHunterPacketDeliveryFields(viper.GetViper())
	if err != nil {
		return hunter.Config{}, err
	}
	config.Packets.Spool.MaxBytes = spoolResources.Effective.MaxBytes
	config.Packets.Spool.MaxRecordBytes = spoolResources.Effective.MaxRecordBytes
	config.Packets.Spool.MaxReadBytes = spoolResources.Effective.MaxReadBytes
	config.Packets.Spool.MaxAge = spoolResources.Effective.MaxAge
	config.Packets.Spool.MaxRecords = spoolResources.Effective.MaxRecords
	config.Packets.Spool.MaxLossRanges = spoolResources.Effective.MaxLossRanges
	config.Packets.DeliveryProfile = common.PacketDeliveryProfile
	config.Packets.AckScope = common.PacketAckScope
	config.Packets, err = config.Packets.Normalize()
	if err != nil {
		return hunter.Config{}, err
	}
	if config.Packets.DeliveryProfile == "reliable" {
		keylogSetting, err := requestedHunterHTTPKeylog(viper.GetViper(), spec.httpFlags)
		if err != nil {
			return hunter.Config{}, err
		}
		config.SetHTTPKeylogRequested(keylogSetting != "")
	}
	config.Processors = endpoints
	config.Failover = selection
	config.ProcessorAddr = ""
	if len(endpoints) > 0 {
		config.ProcessorAddr = endpoints[0].Address
	}
	if !config.TLSEnabled {
		for _, endpoint := range endpoints {
			if endpoint.TLSServerName != "" {
				return hunter.Config{}, fmt.Errorf("processor TLS server name requires TLS (cannot use with --insecure)")
			}
		}
	}
	if config.HunterID == "" {
		config.HunterID, err = os.Hostname()
		if err != nil {
			return hunter.Config{}, fmt.Errorf("failed to get hostname: %w", err)
		}
	}
	if _, err := observationscope.New(observationscope.Facts{NodeID: config.HunterID}); err != nil {
		return hunter.Config{}, fmt.Errorf("hunter.id must be a valid observation source identifier")
	}
	if err := validateHunterForwardingConfig(config); err != nil {
		return hunter.Config{}, err
	}
	if err := hunter.ValidateOfflinePacketDelivery(config); err != nil {
		if config.PreserveFragmentedTCPOriginals {
			return hunter.Config{}, fmt.Errorf("%s: %w", hunterconfig.PreserveFragmentedTCPOriginalsSetting.Key, err)
		}
		if config.PreserveTCPOriginals {
			return hunter.Config{}, fmt.Errorf("%s: %w", hunterconfig.PreserveTCPOriginalsSetting.Key, err)
		}
		return hunter.Config{}, fmt.Errorf("hunter.offline.files: %w", err)
	}
	return config, nil
}

func resolveHunterAPIKey(v *viper.Viper, flags *pflag.FlagSet) (string, error) {
	var value any
	provided := false
	if flags != nil && flags.Lookup("api-key") != nil && flags.Changed("api-key") {
		value = flags.Lookup("api-key").Value.String()
		provided = true
	} else if env, ok := os.LookupEnv("LIPPYCAT_HUNTER_API_KEY"); ok {
		value, provided = env, true
	} else {
		value = v.Get("hunter.api_key")
		provided = v.InConfig("hunter.api_key") || (value != nil && value != "")
		// InConfig treats YAML null as missing. An explicit null credential is
		// still a malformed setting and must not disable authentication silently.
		if section, ok := v.Get("hunter").(map[string]any); ok {
			_, present := section["api_key"]
			provided = provided || present
		}
	}
	if !provided {
		return "", nil
	}
	key, ok := value.(string)
	if !ok || key == "" {
		return "", fmt.Errorf("hunter API key must contain 1–4096 printable ASCII bytes")
	}
	if err := connection.ValidateAPIKey(key); err != nil {
		return "", err
	}
	return key, nil
}

func validateHunterForwardingConfig(config hunter.Config) error {
	if config.SIPBufferSize < 0 {
		return fmt.Errorf("hunter.sip_buffer_size must be non-negative, got %d", config.SIPBufferSize)
	}
	if config.ForwardMode == "" {
		config.ForwardMode = "packets"
	}
	if config.EventDeliveryProfile == "" {
		config.EventDeliveryProfile = "reliable"
	}
	if config.ForwardMode != "packets" && config.ForwardMode != "events" {
		return fmt.Errorf("invalid forward mode %q: must be packets or events", config.ForwardMode)
	}
	if config.EventDeliveryProfile != "reliable" && config.EventDeliveryProfile != "memory_only" {
		return fmt.Errorf("invalid event delivery profile %q: must be reliable or memory-only", config.EventDeliveryProfile)
	}
	if _, err := hunterconfig.NormalizeEventSpoolExhaustionPolicy(config.EventSpoolExhaustionPolicy); err != nil {
		return err
	}
	if err := hunterconfig.ValidateEventFallbackRoute(config.ForwardMode, false, config.EventFallbackToPackets); err != nil {
		return err
	}
	if config.ForwardMode == "events" && config.EventDeliveryProfile == "reliable" && config.EventSpoolDir == "" {
		return fmt.Errorf("reliable event delivery requires a non-empty event spool directory")
	}
	return nil
}
