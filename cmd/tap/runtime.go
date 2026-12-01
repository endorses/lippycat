//go:build tap || all

package tap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/signals"
	"github.com/spf13/viper"
)

// tapRuntimeHooks binds flag-derived setup hooks to a catalog protocol. It is
// topology wiring, not a second protocol specification.
type tapRuntimeHooks struct {
	MediaRuleConfig        *processor.MediaRulesConfig
	ProcessorMedia         bool
	HTTPSelection          bool
	ApplicationIPSelectors bool
	ConfigureGPU           func(GPUConfig) GPUConfig
	ConfigureSource        func(*source.LocalSource)
	RearmSource            func(*source.LocalSource) error
	ConfigureSourceConfig  func(*source.LocalSourceConfig)
}

type tapRuntime struct {
	processor    *processor.Processor
	localSource  *source.LocalSource
	appFilter    *hunter.ApplicationFilter
	sourceConfig source.LocalSourceConfig
	mode         string
	startHook    func(context.Context)
	capturePass  tapCapturePassFactory
	rearmSource  func(*source.LocalSource) error
}

// newTapRuntime constructs the shared processor/source/filter graph used by tap
// protocol commands.
func newTapRuntime(config processor.Config, effectiveBPF string, protocol protocolcatalog.Spec, hooks tapRuntimeHooks) (*tapRuntime, error) {
	gpuConfig, err := resolveTapGPUConfig(protocol)
	if err != nil {
		return nil, err
	}
	if hooks.ConfigureGPU != nil {
		gpuConfig = hooks.ConfigureGPU(gpuConfig)
	}
	if protocol.Name == "email" && config.SMTPAnalysis == nil {
		if err := applyTapEmailBody(&config); err != nil {
			return nil, err
		}
	}
	eventconfig.Bind(filterStoreFlags)
	if config.EventAnalysis == nil {
		config.EventAnalysis = eventconfig.FromViper(viper.GetViper())
	}
	if protocol.Name == "" || protocol.Analyzer == "" {
		return nil, fmt.Errorf("protocol catalog specification is incomplete")
	}
	if err := applyTapFilterStoreConfig(&config); err != nil {
		return nil, err
	}
	if err := applyTapEventTransportConfig(&config); err != nil {
		return nil, err
	}
	if err := applyLICallCorrelationConfig(&config); err != nil {
		return nil, err
	}
	if err := applyLIStoreKeyConfig(nil, &config); err != nil {
		return nil, err
	}
	if err := applyRADIUSLIConfig(nil, &config); err != nil {
		return nil, err
	}
	if err := viper.UnmarshalKey("tap.packets.receiver", &config.PacketCustody); err != nil {
		return nil, fmt.Errorf("decode raw packet custody: %w", err)
	}
	config.MediaRules, err = resolveTapRuntimeMediaRules(config.MediaRules, hooks.MediaRuleConfig)
	if err != nil {
		return nil, err
	}
	if hooks.ProcessorMedia {
		config.MediaRules.Enabled = true
	}
	config.MediaRules, err = processor.NormalizeMediaRulesConfig(config.MediaRules, config.ProcessorID)
	if err != nil {
		return nil, err
	}
	if err := viper.UnmarshalKey("tap.packet_dedup", &config.PacketDedup); err != nil {
		return nil, fmt.Errorf("decode packet duplicate suppression: %w", err)
	}
	if err := viper.UnmarshalKey("li.handover", &config.LIHandover); err != nil {
		return nil, fmt.Errorf("decode LI handover policy: %w", err)
	}
	sourceConfig, err := tapSourceConfigChecked(config, effectiveBPF, protocol)
	if err != nil {
		return nil, err
	}
	if hooks.ConfigureSourceConfig != nil {
		hooks.ConfigureSourceConfig(&sourceConfig)
	}
	sourceConfig, err = source.NormalizeLocalSourceConfig(sourceConfig)
	if err != nil {
		return nil, err
	}
	if err := validateTapOfflineRuntime(config, sourceConfig); err != nil {
		return nil, err
	}
	if sourceConfig.SIPBufferSize < 0 {
		return nil, fmt.Errorf("tap.sip_buffer_size must be non-negative, got %d", sourceConfig.SIPBufferSize)
	}
	if protocol.Name == "radius" && config.LIEnabled {
		scope := config.LIRADIUSScope
		captureTimeout := sourceConfig.RADIUSCorrelation.Lifetime
		if captureTimeout == 0 {
			captureTimeout = 30 * time.Second
		}
		if config.LIRADIUSCorrelationLifetime != captureTimeout {
			return nil, fmt.Errorf("RADIUS capture and LI transaction timeouts must agree")
		}
		if scope.OperatorScope == "" || scope.ProfileRevision == "" {
			return nil, fmt.Errorf("tap radius LI requires explicit LI operator scope and profile revision")
		}
		if scope.OperatorScope != sourceConfig.RADIUSScope.OperatorScope || scope.ProfileRevision != sourceConfig.RADIUSScope.ProfileRevision {
			return nil, fmt.Errorf("RADIUS capture and LI operator scope/profile revision must agree")
		}
		if scope.OriginNodeID != "" && scope.OriginNodeID != config.ProcessorID+"-local" {
			return nil, fmt.Errorf("RADIUS LI origin node must match tap source ID (processor ID plus -local)")
		}
		if scope.SourceID != "" {
			found := false
			for _, name := range sourceConfig.Interfaces {
				if name == scope.SourceID {
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("RADIUS LI source must name a configured tap interface")
			}
		}
		if config.LIRADIUSCorrelationStateFile == "" && config.LIStateFile == "" {
			return nil, fmt.Errorf("RADIUS X2 requires a durable correlation state file or LI state file")
		}
	}
	endpoints := config.UpstreamProcessors
	if len(endpoints) == 0 && config.UpstreamAddr != "" {
		endpoints = []failover.Endpoint{{Address: config.UpstreamAddr}}
	}
	exclusions, err := failover.NewExclusions(config.ListenAddr, endpoints)
	if err != nil {
		return nil, fmt.Errorf("configure tap transport exclusions: %w", err)
	}
	var localTarget *filtering.LocalTarget
	config.PrepareUpstream = func(ctx context.Context, endpoint failover.Endpoint) error {
		if len(sourceConfig.OfflineFiles) > 0 {
			return nil
		}
		return exclusions.Prepare(ctx, endpoint, localTarget.SetTransportExclusion)
	}
	p, err := processor.New(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create processor: %w", err)
	}

	if len(sourceConfig.OfflineFiles) == 0 && exclusions.Filter() != "" {
		logger.Info("Own-traffic BPF exclusion applied")
	}

	sourceConfig.BPFFilter = effectiveBPF
	obsClock := observationclock.NewLive(nil)
	if len(sourceConfig.OfflineFiles) > 0 {
		obsClock = observationclock.NewReplay()
	}
	localSource, err := source.NewLocalSourceChecked(sourceConfig)
	if err != nil {
		return nil, errors.Join(err, p.Shutdown())
	}
	if err := localSource.SetObservationClock(obsClock); err != nil {
		return nil, errors.Join(err, p.Shutdown())
	}
	localTarget = filtering.NewLocalTarget(filtering.LocalTargetConfig{SourceID: localSource.SourceID(), BaseBPF: effectiveBPF, ApplicationIPSelectors: hooks.ApplicationIPSelectors, CentralOnlyFilters: config.MediaRules.Enabled, ProcessorMedia: hooks.ProcessorMedia})
	localTarget.SetBPFUpdater(localSource)
	if len(sourceConfig.OfflineFiles) == 0 {
		if err := localTarget.SetTransportExclusion(exclusions.Filter()); err != nil {
			return nil, errors.Join(err, p.Shutdown())
		}
	}

	appFilter, err := createApplicationFilterWithObservationClock(gpuConfig, obsClock)
	if err != nil {
		return nil, errors.Join(err, p.Shutdown())
	}
	if err := appFilter.SetSourceID(localSource.SourceID()); err != nil {
		appFilter.Close()
		return nil, errors.Join(err, p.Shutdown())
	}
	if hooks.HTTPSelection {
		if err := appFilter.SetHTTPSelectionEnabled(true); err != nil {
			appFilter.Close()
			return nil, errors.Join(err, p.Shutdown())
		}
	}
	localSource.SetApplicationFilter(appFilter)
	localTarget.SetApplicationFilter(appFilter)
	if hooks.ConfigureSource != nil {
		hooks.ConfigureSource(localSource)
	}

	p.SetPacketSource(localSource)
	p.SetFilterTarget(localTarget)
	mode := "standalone"
	if config.UpstreamAddr != "" || len(config.UpstreamProcessors) > 0 {
		mode = "hierarchical"
	}
	return &tapRuntime{
		processor:    p,
		localSource:  localSource,
		appFilter:    appFilter,
		sourceConfig: sourceConfig,
		mode:         mode,
		rearmSource:  hooks.RearmSource,
	}, nil
}

func applyTapEventTransportConfig(config *processor.Config) error {
	var err error
	config.UpstreamEventDestinationAccess, err = cmdutil.ResolveEventDestinationAccess(viper.GetViper(), eventTransportFlags, "tap")
	if err != nil {
		return err
	}
	config.UpstreamEventDestination, err = cmdutil.ResolveEventDestination(viper.GetViper(), eventTransportFlags, "tap")
	if err != nil {
		return err
	}
	config.EventDestinationID, err = cmdutil.ResolveEventIngressDestination(viper.GetViper(), eventTransportFlags, "tap")
	if err != nil {
		return err
	}
	config.UpstreamForwardMode = strings.ToLower(viper.GetString("tap.forward_mode"))
	config.UpstreamEventDeliveryProfile = normalizeEventProfile(viper.GetString("tap.events.delivery_profile"))
	config.UpstreamEventSpoolDirectory = viper.GetString("tap.events.spool.dir")
	config.UpstreamEventSpoolMaxAge, _, err = hunterconfig.TapEventSpoolAge.Resolve(viper.GetViper(), eventTransportFlags)
	if err != nil {
		return err
	}
	config.UpstreamEventSpoolMaxBytes, err = tapEventSpoolBytesSetting.Resolve(viper.GetViper(), eventTransportFlags)
	if err != nil {
		return err
	}
	config.UpstreamEventSpoolExhaustionPolicy = strings.ToLower(viper.GetString("tap.events.spool.exhaustion_policy"))
	config.EventIngressProfile = normalizeEventProfile(viper.GetString("tap.events.ingress.profile"))
	config.EventIngressWALDirectory = cmdutil.GetStringConfig("tap.events.ingress.wal_dir", eventIngressWALDir)

	if config.UpstreamForwardMode != "packets" && config.UpstreamForwardMode != "events" {
		return fmt.Errorf("invalid forward mode %q: must be packets or events", config.UpstreamForwardMode)
	}
	if config.UpstreamEventDeliveryProfile != "reliable" && config.UpstreamEventDeliveryProfile != "memory_only" {
		return fmt.Errorf("invalid event delivery profile %q: must be reliable or memory-only", config.UpstreamEventDeliveryProfile)
	}
	config.UpstreamEventFallbackToPackets, err = resolveTapEventFallback(config.UpstreamForwardMode)
	if err != nil {
		return err
	}
	if config.UpstreamEventSpoolExhaustionPolicy != "drop_oldest" && config.UpstreamEventSpoolExhaustionPolicy != "drop_new" {
		return fmt.Errorf("invalid event spool exhaustion policy %q: must be drop_oldest or drop_new", config.UpstreamEventSpoolExhaustionPolicy)
	}
	if config.UpstreamForwardMode == "events" && config.UpstreamEventDeliveryProfile == "reliable" && config.UpstreamEventSpoolDirectory == "" {
		return fmt.Errorf("reliable upstream event delivery requires a non-empty event spool directory")
	}
	if config.EventIngressProfile != "reliable" && config.EventIngressProfile != "memory_only" {
		return fmt.Errorf("invalid event ingress profile %q: must be reliable or memory-only", config.EventIngressProfile)
	}
	if config.EventIngressProfile == "reliable" && config.EventIngressWALDirectory == "" {
		return fmt.Errorf("reliable event ingress requires --event-ingress-wal-dir")
	}
	config.EventIngressWALMaxBytes, config.EventIngressMaxBatchBytes, err = resolveTapEventIngressLimits()
	return err
}

func resolveTapEventIngressLimits() (int64, int, error) {
	wal, err := tapEventIngressWALBytes.Resolve(viper.GetViper(), eventTransportFlags)
	if err != nil {
		return 0, 0, err
	}
	batch, err := tapEventIngressBatchBytes.Resolve(viper.GetViper(), eventTransportFlags)
	if err != nil {
		return 0, 0, err
	}
	if batch < protoadapter.MaxEncodedBatchBytes {
		return 0, 0, fmt.Errorf("%s: max batch bytes must be at least %d", tapEventIngressBatchBytes.Key, protoadapter.MaxEncodedBatchBytes)
	}
	// The settings bound the selected unsigned counts to their target widths.
	return int64(wal), int(batch), nil
}

func normalizeEventProfile(profile string) string {
	return strings.ReplaceAll(strings.ToLower(profile), "-", "_")
}

func tapSourceConfig(config processor.Config, effectiveBPF string, protocol protocolcatalog.Spec) source.LocalSourceConfig {
	includeHTTPHeaders := config.LogConfig != nil && config.LogConfig.IncludeHTTPHeaders
	return source.LocalSourceConfig{
		Interfaces:         cmdutil.GetStringSliceConfig("tap.interfaces", interfaces),
		BPFFilter:          effectiveBPF,
		BatchSize:          cmdutil.GetIntConfig("tap.batch_size", batchSize),
		BatchTimeout:       time.Duration(cmdutil.GetIntConfig("tap.batch_timeout_ms", batchTimeout)) * time.Millisecond,
		BufferSize:         cmdutil.GetIntConfig("tap.buffer_size", bufferSize),
		SIPBufferSize:      cmdutil.GetIntConfig("tap.sip_buffer_size", sipBufferSize),
		BatchBuffer:        1000,
		ProcessorID:        config.ProcessorID,
		ProtocolMode:       string(protocol.Analyzer),
		IncludeHTTPHeaders: includeHTTPHeaders,
	}
}

var tapSnaplenSetting = cmdutil.CountSetting{Key: "tap.capture.snaplen", Flag: "snaplen", Environment: "LIPPYCAT_TAP_CAPTURE_SNAPLEN", Default: pcaptypes.DefaultPcapSnapshotLen}

func tapSourceConfigChecked(config processor.Config, effectiveBPF string, protocol protocolcatalog.Spec) (source.LocalSourceConfig, error) {
	sourceConfig := tapSourceConfig(config, effectiveBPF, protocol)
	if err := bindTapResourceSettings(viper.GetViper(), filterStoreFlags); err != nil {
		return source.LocalSourceConfig{}, err
	}
	var err error
	sourceConfig, err = resolveTapResourcesFrom(viper.GetViper(), filterStoreFlags, sourceConfig)
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	payloadBytes, err := resolveTapCapturePayload(viper.GetViper())
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	sourceConfig.CapturePayloadBytes = payloadBytes
	sourceConfig.ForwardingPayloadBytes, err = resolveTapForwardingPayload(viper.GetViper())
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	files, limits, err := resolveTapOfflineSource()
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	sourceConfig.OfflineReaderLimits = limits
	sourceConfig.OfflinePasses, err = resolveTapOfflinePasses(files)
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	sourceConfig.OfflinePace, err = tapOfflinePaceSetting.Resolve(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	if sourceConfig.OfflinePace && len(files) == 0 {
		return source.LocalSourceConfig{}, fmt.Errorf("tap.offline.pace requires offline files")
	}
	requested, err := tapSnaplenSetting.Resolve(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	if err := pcaptypes.ValidateSnaplen(requested); err != nil {
		return source.LocalSourceConfig{}, fmt.Errorf("%s: %w", tapSnaplenSetting.Key, err)
	}
	sourceConfig.Snaplen = requested
	if len(files) > 0 {
		sourceConfig.OfflineFiles = files
		sourceConfig.Interfaces = nil
		sourceConfig.Snaplen = 0
	}
	if len(files) == 0 {
		sourceConfig.Interfaces, err = resolveTapInterfaces()
		if err != nil {
			return source.LocalSourceConfig{}, err
		}
	}
	sourceConfig.SIPPriority, err = resolveTapSIPPriorityConfig(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	return sourceConfig, nil
}

func (r *tapRuntime) run(nodeName string, config processor.Config) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cleanup := signals.SetupHandler(ctx, cancel)
	defer cleanup()
	return r.runWithContext(ctx, nodeName, config)
}

// runWithContext joins the processor on normal finite completion and on stop.
// The processor owns capture, protocol finalization and output drain order.
func (r *tapRuntime) runWithContext(parent context.Context, nodeName string, config processor.Config) (runErr error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	passes := &tapCapturePasses{lifetime: ctx, factory: r.capturePass}
	defer func() { runErr = errors.Join(runErr, passes.close()) }()
	if err := passes.replace(ctx); err != nil {
		return errors.Join(fmt.Errorf("initialize tap protocol pass: %w", err), r.processor.Shutdown())
	}
	if err := r.localSource.SetReplayPassRearm(func(setup context.Context, _ uint32) error {
		if err := r.appFilter.ResetCaptureAnalysis(); err != nil {
			return fmt.Errorf("reset tap capture analysis: %w", err)
		}
		if r.rearmSource != nil {
			if err := r.rearmSource(r.localSource); err != nil {
				return fmt.Errorf("rearm tap protocol source: %w", err)
			}
		}
		if err := passes.replace(setup); err != nil {
			return err
		}
		r.processor.RefreshLocalCallLifecycleObserver()
		return nil
	}); err != nil {
		return errors.Join(err, r.processor.Shutdown())
	}
	result := make(chan error, 1)
	go func() { result <- r.processor.Start(ctx) }()
	if r.startHook != nil {
		r.startHook(ctx)
	}
	var err error
	select {
	case err = <-result:
	case <-r.localSource.InitialCaptureReady():
		logger.Info(nodeName+" started successfully", "listen", config.ListenAddr, "mode", r.mode)
		err = <-result
	}
	if err != nil {
		logger.Error(nodeName+" failed", "error", err)
		return err
	}
	logger.Info(nodeName + " stopped")
	return nil
}
