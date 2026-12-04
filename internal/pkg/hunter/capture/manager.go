//go:build hunter || all

package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/failover"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

// Manager handles packet capture lifecycle
type Manager struct {
	admission             captureAdmissionGate
	admissionAllowed      func() bool
	activeCancel          atomic.Pointer[captureCancellation]
	lifecycleMu           sync.Mutex
	resultMu              sync.Mutex
	activeGeneration      *captureGeneration
	finalObservation      time.Time
	finalObservationKnown bool
	confirmedLinks        []layers.LinkType // guarded by resultMu; successful readiness only
	onTerminalError       func(error)
	captureOptions        capture.CaptureOptions
	captureInterfaces     func() []pcaptypes.PcapInterface
	boundaryNow           func() time.Time
	liveObservationNow    func() time.Time
	retiredSource         <-chan struct{} // lifecycleMu; a joined source publishes one boundary

	fragmentApplicationPolicy func() uint64
	liveFragmentPublication   atomic.Pointer[liveFragmentPublication]

	// Configuration
	hunterID              string
	offlineValidated      bool
	offlineNextPrepared   bool
	offlinePredicate      *bpfutil.Predicate
	offlineFiles          []string
	interfaces            []string
	baseFilter            string
	capturePayloadBytes   uint64
	forwardingPayloadPool *payloadbudget.Pool
	bufferSize            int
	sipPriority           capture.SIPPriorityConfig
	sipBufferSize         int
	processorAddr         string // Legacy processor address (for automatic port exclusion)
	processors            []failover.Endpoint
	processorPeersMu      sync.RWMutex
	processorPeers        map[string][]netip.Addr
	resolveProcessor      func(context.Context, string) ([]netip.Addr, error)

	finiteForwardingBackpressure bool

	// Packet buffer (shared with forwarding)
	bufferMu     sync.RWMutex                 // publishes replacements to concurrent telemetry readers
	initialLanes *capture.PreparedPacketLanes // lifecycleMu, until first activation or stop
	packetBuffer *capture.PacketBuffer
	stopBuffer   atomic.Pointer[capture.PacketBuffer] // nonblocking shutdown admission fence

	// Capture lifecycle
	captureCtx    context.Context
	captureCancel context.CancelFunc
	captureDone   chan struct{}   // Signals when capture goroutines have exited
	mainCtx       context.Context // Main hunter context (for buffer lifetime)
}

type captureCancellation struct{ cancel context.CancelFunc }

// RequestStop cancels input without joining or acquiring lifecycle locks. It is
// safe at an access-publication boundary that already holds the spool lock.
func (m *Manager) RequestStop() {
	if active := m.activeCancel.Load(); active != nil {
		active.cancel()
	}
}

func (m *Manager) publishCaptureCancellation() error {
	m.activeCancel.Store(&captureCancellation{cancel: m.captureCancel})
	// Publish then recheck: StopAdmission either sees this cancellation, or
	// this setup sees the permanent fence. No newly published setup is missed.
	if err := m.checkAdmission(); err != nil {
		m.captureCancel()
		return err
	}
	if m.admissionAllowed != nil && !m.admissionAllowed() {
		m.captureCancel()
		return packetspool.ErrDestinationBlocked
	}
	return m.checkAdmission()
}

// Config contains capture manager configuration
type Config struct {
	InitialLanes *capture.PreparedPacketLanes
	// AdmissionAllowed is checked before every source activation. It must not
	// acquire capture lifecycle locks. Nil preserves ordinary capture behavior.
	AdmissionAllowed func() bool
	// OnOriginalRecord counts backend records before transformations or queue
	// admission. It must be thread-safe and nonblocking.
	OnOriginalRecord   func()
	LiveObservationNow func() time.Time
	// FragmentApplicationPolicy is the current native application matcher
	// publication. Live groups cannot be retained without an observable owner.
	FragmentApplicationPolicy func() uint64

	// OnTerminalError must not block or reenter capture lifecycle methods.
	// It reports the first runtime failure before the generation finishes joining.
	OnTerminalError                func(error)
	HunterID                       string
	Snaplen                        int
	Promiscuous                    *bool
	ReadTimeoutMS                  *int
	KernelBufferBytes              *int
	ESPConfig                      *capture.OfflineESPConfig
	RetainFragmentOriginals        bool
	RetainLiveTCPOriginals         bool
	RetainLiveTCPFragmentOriginals bool
	ReassembleIPFragments          bool
	IPv4Defrag                     capture.IPv4DefragConfig
	IPv6Defrag                     capture.IPv6DefragConfig
	FilterInstaller                capture.FilterInstaller
	// CaptureInterfaces optionally supplies capture devices for embedding/tests.
	CaptureInterfaces     func() []pcaptypes.PcapInterface
	RADIUSPorts           []uint16
	OfflinePace           bool
	OfflineReaderLimits   *capture.OfflineReaderLimits
	OfflineFiles          []string // One finite argument-order pass; requires HunterID.
	Interfaces            []string // Network interfaces to capture on
	BaseFilter            string   // Base BPF filter
	CapturePayloadBytes   uint64
	ForwardingPayloadPool *payloadbudget.Pool
	BufferSize            int // Packet buffer size
	SIPPriority           capture.SIPPriorityConfig
	SIPBufferSize         int    // SIP priority buffer size (0 = match BufferSize)
	ProcessorAddr         string // Processor address (for automatic port exclusion)
	Processors            []failover.Endpoint
	ResolveProcessor      func(context.Context, string) ([]netip.Addr, error)

	// FiniteForwardingBackpressure limits read-ahead for file replay on the
	// shared forwarding pool. The forwarding consumer must service its pressure.
	FiniteForwardingBackpressure bool
}

// New creates a new capture manager
func New(config Config, mainCtx context.Context) *Manager {
	if len(config.OfflineFiles) > 0 && config.OfflineReaderLimits == nil {
		limits := capture.DefaultOfflineReaderLimits()
		config.OfflineReaderLimits = &limits
	}
	if config.CapturePayloadBytes == 0 {
		config.CapturePayloadBytes = capture.DefaultInputPayloadBytes
	}
	m := &Manager{
		initialLanes:          config.InitialLanes,
		admissionAllowed:      config.AdmissionAllowed,
		boundaryNow:           time.Now,
		liveObservationNow:    config.LiveObservationNow,
		captureOptions:        (capture.CaptureOptions{OfflineReaderLimits: config.OfflineReaderLimits, OfflinePace: config.OfflinePace, OnOriginalRecord: config.OnOriginalRecord, SourceNodeID: config.HunterID, Snaplen: config.Snaplen, Promiscuous: config.Promiscuous, ReadTimeoutMS: config.ReadTimeoutMS, KernelBufferBytes: config.KernelBufferBytes, ESPConfig: config.ESPConfig, ReassembleIPFragments: config.ReassembleIPFragments, RetainFragmentOriginals: config.RetainFragmentOriginals, RetainLiveTCPOriginals: config.RetainLiveTCPOriginals, RetainLiveTCPFragmentOriginals: config.RetainLiveTCPFragmentOriginals, RequireLiveTCPOriginals: config.RetainLiveTCPOriginals, IPv4Defrag: config.IPv4Defrag, IPv6Defrag: config.IPv6Defrag, FilterInstaller: config.FilterInstaller}).Clone(),
		captureInterfaces:     config.CaptureInterfaces,
		onTerminalError:       config.OnTerminalError,
		hunterID:              config.HunterID,
		interfaces:            append([]string(nil), config.Interfaces...),
		offlineFiles:          append([]string(nil), config.OfflineFiles...),
		baseFilter:            config.BaseFilter,
		bufferSize:            config.BufferSize,
		capturePayloadBytes:   config.CapturePayloadBytes,
		forwardingPayloadPool: config.ForwardingPayloadPool,
		sipBufferSize:         config.SIPBufferSize,
		sipPriority:           config.SIPPriority.Clone(),
		processorAddr:         config.ProcessorAddr,
		processors:            append([]failover.Endpoint(nil), config.Processors...),
		mainCtx:               mainCtx,
		processorPeers:        make(map[string][]netip.Addr),
		resolveProcessor:      config.ResolveProcessor,

		finiteForwardingBackpressure: config.FiniteForwardingBackpressure,
		fragmentApplicationPolicy:    config.FragmentApplicationPolicy,
	}
	if m.resolveProcessor == nil {
		m.resolveProcessor = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	for _, endpoint := range m.processors {
		host, _, err := net.SplitHostPort(endpoint.Address)
		if err != nil {
			continue
		}
		if address, err := netip.ParseAddr(host); err == nil {
			m.processorPeers[endpoint.Address] = []netip.Addr{address.Unmap().WithZone("")}
		}
	}
	return m
}

// GetPacketBuffer returns the packet buffer channel for reading packets
func (m *Manager) GetPacketBuffer() *capture.PacketBuffer {
	m.bufferMu.RLock()
	defer m.bufferMu.RUnlock()
	return m.packetBuffer
}

func (m *Manager) CaptureActive() bool {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.captureDone == nil {
		return false
	}
	select {
	case <-m.captureDone:
		return false
	default:
		return true
	}
}

// ActiveCaptureEpoch is the capture-owned activation published before any
// source queues packets. Empty means no successfully activated scoped source.
func (m *Manager) ActiveCaptureEpoch() string {
	epoch := admissionValue(m.admission.state.Load()).epoch
	if epoch == nil {
		return ""
	}
	return *epoch
}

// OwnsCaptureEpoch fails closed for missing or unknown capture identity. A
// transport replacement does not rotate it; a physical source reopen does.
func (m *Manager) OwnsCaptureEpoch(epoch string) bool {
	return epoch != "" && epoch == m.ActiveCaptureEpoch()
}

// ValidateCaptureFilters checks the complete effective capture expression without
// changing source ownership, activation identity or packet queues.
func (m *Manager) ValidateCaptureFilters(filters []*management.Filter) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	_, _, err := m.validateCaptureFiltersLocked(filters)
	return err
}

func (m *Manager) validateCaptureFiltersLocked(filters []*management.Filter) ([]*management.Filter, string, error) {
	effective, err := sharedfilter.ProjectCapturePolicy(filters, sharedfilter.CapturePolicyOptions{SourceID: m.hunterID})
	if err != nil {
		return nil, "", fmt.Errorf("validate capture filters: %w", err)
	}
	expression := m.buildCombinedBPFFilter(effective)
	var live *bpfutil.Predicate
	if len(m.offlineFiles) == 0 {
		live = m.liveCapturePredicate(effective)
		if _, exact := m.captureOptions.FilterInstaller.(capture.KernelFilterInstaller); expression != "" && m.captureOptions.FilterInstaller != nil && !exact && m.captureInterfaces == nil {
			return nil, "", capture.ErrKernelPolicyInstallerConflict
		}
	}
	m.resultMu.Lock()
	links := append([]layers.LinkType(nil), m.confirmedLinks...)
	generation := m.activeGeneration
	var compiler *capture.CaptureCompilerLease
	running := generation != nil && !generation.finished
	if running {
		compiler = generation.compiler
	}
	m.resultMu.Unlock()
	if len(m.offlineFiles) == 0 && running {
		if compiler == nil {
			return nil, "", capture.ErrCaptureCompilerExpired
		}
		compileErr := compiler.ValidatePredicate(m.mainCtx, *live)
		m.resultMu.Lock()
		sameGeneration := m.activeGeneration == generation
		current := sameGeneration && !generation.finished && generation.compiler == compiler
		m.resultMu.Unlock()
		if !sameGeneration {
			return nil, "", capture.ErrCaptureCompilerExpired
		}
		if compileErr == nil && current {
			return effective, expression, nil
		}
		// Source cleanup can finish before generation-level callbacks and result
		// bookkeeping join. Recheck after compilation: a physically retired source
		// permits ordinary preflight, but an expired lease on any remaining source
		// must not be mistaken for an unstarted capture. Restart still joins the
		// generation's captureDone before opening replacement handles.
		if !compiler.AllSourcesJoined() && compiler.AllSourcesRetiring() {
			// Reuse the existing capture-join bound while waiting on actual cleanup
			// events. An explicitly revoked capability on an active source never
			// enters this wait; neither does one retired source among active peers.
			ctx, cancel := context.WithTimeout(m.mainCtx, 5*time.Second)
			joinErr := compiler.WaitForSourcesJoined(ctx)
			cancel()
			if joinErr != nil {
				return nil, "", fmt.Errorf("join retiring capture sources: %w", joinErr)
			}
			m.resultMu.Lock()
			sameGeneration = m.activeGeneration == generation
			m.resultMu.Unlock()
			if !sameGeneration {
				return nil, "", capture.ErrCaptureCompilerExpired
			}
		}
		if !compiler.AllSourcesJoined() {
			if compileErr != nil {
				return nil, "", fmt.Errorf("validate active capture expression: %w", compileErr)
			}
			return nil, "", capture.ErrCaptureCompilerExpired
		}
	}
	if len(m.offlineFiles) > 0 {
		if err := m.validateOfflineConfig(); err != nil {
			return nil, "", err
		}
		options := m.captureOptions.Clone()
		options.OfflinePredicate = m.offlineCapturePredicate(effective)
		if err := capture.ValidateOfflineSourceFilters(m.mainCtx, m.offlineFiles, "", options); err != nil {
			return nil, "", err
		}
	} else {
		names, err := capture.NormalizeLiveInterfaceNames(m.interfaces)
		if err != nil {
			return nil, "", err
		}
		if m.captureInterfaces == nil && len(names) > 0 {
			// The ordinary live provider uses these exact configured devices. Compile
			// with their real lookupnet context without opening receiving sockets.
			for _, name := range names {
				if err := bpfutil.ValidateLivePredicate(live, links, name); err != nil &&
					(!errors.Is(err, bpfutil.ErrLiveCaptureRequired) || errors.Is(err, bpfutil.ErrContextRequired)) {
					return nil, "", fmt.Errorf("validate capture expression: %w", err)
				}
			}
		} else if err := bpfutil.ValidateLivePredicate(live, links, ""); err != nil &&
			!errors.Is(err, bpfutil.ErrContextRequired) && !errors.Is(err, bpfutil.ErrLiveCaptureRequired) {
			return nil, "", fmt.Errorf("validate capture expression: %w", err)
		}
	}
	// Before activation or after a fully joined generation, injected providers
	// cannot be enumerated observationally: their handles may
	// represent files or a different device context. Their contextual failures
	// remain deferred to backend setup, as do configurations without device names.
	// Offline sources above remain strict. Concrete DLT/kernel installation still
	// belongs to activation even after ordinary-device context preflight succeeds.
	// Live-only extensions remain indeterminate even for named devices: dead
	// compilation can stop before parsing their remaining expression.
	return effective, expression, nil
}

// Start begins packet capture with the given BPF filter
func (m *Manager) Start(dynamicFilters []*management.Filter) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.start(dynamicFilters)
}

// PrepareBuffer lets transport/policy setup precede capture without exposing a
// nil packet queue or opening an interface under an unverified shared policy.
func (m *Manager) PrepareBuffer() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.prepareBuffer()
}

// RetainOfflineTCPFragmentOriginals applies an opened finite spool's sticky
// capture profile before the buffer or any reader starts.
func (m *Manager) RetainOfflineTCPFragmentOriginals() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if !m.IsOffline() || !m.captureOptions.ReassembleIPFragments || m.offlineValidated || m.packetBuffer != nil {
		return errors.New("offline TCP fragment retention requires an unprepared file capture owner")
	}
	m.captureOptions.RetainFragmentOriginals = true
	m.finiteForwardingBackpressure = true
	return nil
}

// RetainLiveTCPFragmentOriginals applies an opened live spool's sticky profile
// before any buffer or capture handle can be published.
func (m *Manager) RetainLiveTCPFragmentOriginals() error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.IsOffline() || !m.captureOptions.ReassembleIPFragments || m.captureOptions.RetainFragmentOriginals ||
		m.offlineValidated || m.packetBuffer != nil {
		return errors.New("live TCP fragment retention requires an unprepared live capture owner")
	}
	m.captureOptions.RetainLiveTCPOriginals = true
	m.captureOptions.RequireLiveTCPOriginals = true
	m.captureOptions.RetainLiveTCPFragmentOriginals = true
	return nil
}

func (m *Manager) newPacketBuffer() (*capture.PacketBuffer, error) {
	buffer, err := capture.NewPacketBufferWithConfig(m.mainCtx, capture.PacketBufferConfig{
		PreparedLanes:   m.initialLanes,
		RegularCapacity: m.bufferSize, SIPCapacity: m.sipBufferSize, SIPPriority: m.sipPriority,
		LiveObservationNow: m.liveObservationNow,
		InputPayloadBytes:  m.capturePayloadBytes, ForwardingPayloadPool: m.forwardingPayloadPool,
		FiniteForwardingBackpressure: m.finiteForwardingBackpressure,
	})
	if err == nil {
		m.initialLanes = nil
	}
	return buffer, err
}

func (m *Manager) prepareBuffer() error {
	if err := m.checkAdmission(); err != nil {
		return err
	}
	if !m.offlineValidated {
		if err := m.validateOfflineConfig(); err != nil {
			return err
		}
		m.offlineValidated = true
	}
	if m.packetBuffer != nil {
		return nil
	}
	buffer, err := m.newPacketBuffer()
	if err != nil {
		return fmt.Errorf("create packet buffer: %w", err)
	}
	if err := m.withAdmissionCommit(func() error {
		m.bufferMu.Lock()
		m.packetBuffer = buffer
		m.stopBuffer.Store(buffer)
		m.bufferMu.Unlock()
		if m.checkAdmission() != nil {
			buffer.FenceInputs()
		}
		return nil
	}); err != nil {
		buffer.Close()
		return err
	}
	return nil
}

func (m *Manager) start(dynamicFilters []*management.Filter) error {
	if err := m.checkAdmission(); err != nil {
		return err
	}
	if m.admissionAllowed != nil && !m.admissionAllowed() {
		return packetspool.ErrDestinationBlocked
	}
	if len(m.offlineFiles) == 0 && m.captureDone != nil {
		select {
		case <-m.captureDone:
		default:
			return errors.New("packet capture is already running")
		}
	}
	effective, bpfFilter, err := m.validateCaptureFiltersLocked(dynamicFilters)
	if err != nil {
		return err
	}
	if len(m.offlineFiles) > 0 {
		return m.startOffline(effective)
	}
	if err := m.validateFragmentRetention(); err != nil {
		return err
	}
	// Direct Start after EOF or Quiesce also reopens a joined physical source.
	// Retire the prior identity only after the active-run and admission checks.
	if err := m.retireCaptureSource(true); err != nil {
		return err
	}
	names, err := capture.NormalizeLiveInterfaceNames(m.interfaces)
	if err != nil {
		return err
	}
	if len(names) == 0 && m.captureInterfaces == nil {
		return errors.New("capture requires at least one interface")
	}
	m.interfaces = names
	logger.Info("Starting packet capture",
		"interfaces", m.interfaces,
		"active_filters", len(effective))

	// Create capture context
	m.captureCtx, m.captureCancel = context.WithCancel(m.mainCtx)
	if err := m.publishCaptureCancellation(); err != nil {
		return err
	}

	// Create packet buffer ONLY on first start
	// Don't recreate on restart - forwardPackets() is already reading from it
	// IMPORTANT: Use mainCtx (not captureCtx) so buffer survives capture restarts
	if err := m.prepareBuffer(); err != nil {
		m.captureCancel()
		m.captureCtx = nil
		m.captureCancel = nil
		return err
	}

	// Create PCAP interfaces
	var devices []pcaptypes.PcapInterface
	for _, iface := range m.interfaces {
		devices = append(devices, pcaptypes.CreateLiveInterface(iface))
	}

	if m.captureInterfaces != nil {
		devices = m.captureInterfaces()
	}
	if err := m.checkAdmission(); err != nil {
		m.captureCancel()
		return err
	}
	ready := make(chan error, 1)
	generation := &captureGeneration{ctx: m.captureCtx, done: make(chan struct{})}
	m.resultMu.Lock()
	generation.callback = m.onTerminalError
	m.activeGeneration = generation
	m.resultMu.Unlock()
	m.captureDone = generation.done
	options := m.captureOptions.Clone()
	if options.RetainFragmentOriginals || options.RetainLiveTCPOriginals {
		options.PhysicalPolicyGeneration = m.liveFragmentPolicyGeneration
	}
	predicate := m.liveCapturePredicate(effective)
	if len(predicate.All)+len(predicate.Any) > 0 {
		options.LivePredicate = predicate
	}
	callerCompilerReady := options.OnCaptureCompilerReady
	options.OnCaptureCompilerReady = func(compiler *capture.CaptureCompilerLease) error {
		return m.withAdmissionCommit(func() error {
			if callerCompilerReady != nil {
				if err := callerCompilerReady(compiler); err != nil {
					return err
				}
			}
			m.resultMu.Lock()
			defer m.resultMu.Unlock()
			if err := m.checkAdmission(); err != nil {
				return err
			}
			if compiler == nil || m.activeGeneration != generation || generation.finished || generation.ctx.Err() != nil {
				return capture.ErrCaptureCompilerExpired
			}
			generation.compiler = compiler
			return nil
		})
	}
	// Scoped activation adds a final atomic epoch fence. An ordinary unscoped
	// embedding must keep a nil activation hook: capture intentionally requires
	// source identity whenever an activation observer is present. Its compiler,
	// cancellation publication and readiness paths still enforce the stop gate.
	callerActivation := options.OnCaptureActivation
	if m.hunterID != "" || callerActivation != nil {
		options.OnCaptureActivation = func(epoch string) error {
			return m.withAdmissionCommit(func() error {
				if m.hunterID == "" && callerActivation != nil {
					if err := callerActivation(epoch); err != nil {
						return err
					}
				}
				m.resultMu.Lock()
				defer m.resultMu.Unlock()
				if err := m.checkAdmission(); err != nil {
					return err
				}
				if err := generation.ctx.Err(); err != nil {
					return err
				}
				if m.activeGeneration != generation || generation.finished {
					return errors.New("capture activation generation is no longer current")
				}
				if m.hunterID != "" {
					if epoch == "" {
						return errors.New("capture activation epoch is unavailable")
					}
					if err := m.publishCaptureEpoch(&epoch); err != nil {
						return err
					}
					generation.fragmentEpoch = epoch
					return nil
				}
				return m.publishCaptureEpoch(nil)
			})
		}
	}
	options.OnRuntimeError = func(err error) { m.reportGenerationError(generation, err) }
	options.OnFragmentDiagnostics = func(snapshot capture.FragmentDiagnostics) {
		m.recordFragmentGeneration(generation, fragmenttelemetry.ModeLive, snapshot)
	}
	buffer := m.packetBuffer
	// Bind ownership at launch; never close a later generation's channel or read
	// replacement context/buffer fields from this goroutine.
	go func(ctx context.Context, done chan struct{}, options capture.CaptureOptions) {
		defer close(done)
		var readySucceeded atomic.Bool
		err := capture.InitWithBufferReadyChecked(ctx, devices, bpfFilter, buffer, func(links []layers.LinkType, err error) {
			if err == nil {
				err = m.checkAdmission()
			}
			if err == nil {
				m.resultMu.Lock()
				if m.activeGeneration == generation && !generation.finished {
					m.confirmedLinks = append([]layers.LinkType(nil), links...)
				}
				m.resultMu.Unlock()
			}
			readySucceeded.Store(err == nil)
			ready <- err
		}, options)
		if readySucceeded.Load() && err != nil && !captureCancellationOnly(err) {
			m.reportGenerationError(generation, err)
		}
		m.setGenerationResult(generation, err)
		m.retryGenerationOfflineCleanup(generation)
		m.finishGeneration(generation)
	}(generation.ctx, generation.done, options)

	if err := <-ready; err != nil {
		m.captureCancel()
		<-m.captureDone
		return fmt.Errorf("initialize packet capture: %w", err)
	}
	if err := m.checkAdmission(); err != nil {
		m.captureCancel()
		<-generation.done
		return err
	}
	logger.Info("Packet capture started", "interfaces", m.interfaces)
	return nil
}

// Restart stops and restarts packet capture with updated filters
func (m *Manager) Restart(dynamicFilters []*management.Filter) error {
	return m.restart(dynamicFilters)
}

// PublishCapturePolicy joins the old source generation before publishing policy,
// and opens replacement receiving handles only after publication succeeds. The
// callback must not reenter capture lifecycle methods. Queue/consumer draining
// belongs to the caller's policy coordinator, not this source-ordering boundary.
//
// Before first Start, publication only stages policy in the callback; startup
// remains responsible for installing that staged policy. After publication, a
// source setup failure leaves the published policy inactive and is returned to
// the caller. This method never restores application policy or reopens old policy.
func (m *Manager) PublishCapturePolicy(filters []*management.Filter, publish func() error) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := m.checkAdmission(); err != nil {
		return err
	}
	if publish == nil {
		return errors.New("capture policy publication callback is required")
	}
	effective, _, err := m.validateCaptureFiltersLocked(filters)
	if err != nil {
		return err
	}
	if len(m.offlineFiles) > 0 && m.captureDone != nil {
		return errors.New("finite offline capture does not support policy replacement")
	}
	if err := m.mainCtx.Err(); err != nil {
		return err
	}
	started := m.captureDone != nil
	if started {
		ctx, cancel := context.WithTimeout(m.mainCtx, 5*time.Second)
		err := m.quiesce(ctx)
		cancel()
		if err != nil {
			return fmt.Errorf("join capture before policy publication: %w", err)
		}
		// Old physical authority ends at the joined generation even if the
		// callback fails. No replacement receiver exists during publication.
		if err := m.retireCaptureSource(true); err != nil {
			return err
		}
	}
	if err := m.withAdmissionCommit(publish); err != nil {
		return fmt.Errorf("publish capture policy: %w", err)
	}
	if !started {
		return nil
	}
	if err := m.start(effective); err != nil {
		return fmt.Errorf("start published capture policy: %w", err)
	}
	return nil
}

func (m *Manager) restart(dynamicFilters []*management.Filter) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := m.checkAdmission(); err != nil {
		return err
	}
	effective, _, err := m.validateCaptureFiltersLocked(dynamicFilters)
	if err != nil {
		return err
	}
	dynamicFilters = effective
	if len(m.offlineFiles) > 0 && m.captureDone != nil {
		return errors.New("finite offline capture does not support restart")
	}
	if m.captureDone == nil {
		return nil
	}
	logger.Info("Restarting packet capture to apply filter changes")

	// Save references to old capture state BEFORE Start() overwrites them
	oldCaptureDone := m.captureDone
	oldCaptureCancel := m.captureCancel
	logger.Debug("Saved old capture state", "has_done_channel", oldCaptureDone != nil, "has_cancel_func", oldCaptureCancel != nil)

	// Stop the old generation before opening replacement handles. Its final
	// packets must remain on the old side of the RADIUS capture boundary.
	if oldCaptureCancel != nil {
		logger.Debug("Cancelling old capture context")
		oldCaptureCancel()
	}

	// Wait for old capture goroutines to fully exit
	// This prevents race conditions where both old and new goroutines write to the buffer
	if oldCaptureDone != nil {
		logger.Debug("Waiting for old capture goroutines to exit...")
		select {
		case <-oldCaptureDone:
			logger.Debug("Old capture goroutines exited cleanly")
		case <-time.After(5 * time.Second):
			return fmt.Errorf("timeout waiting for old capture to stop")
		}
	} else {
		logger.Debug("No old capture to wait for (first start)")
	}

	// Every source reopen can miss a competing request, including a processor
	// exclusion refresh. Publish only after old readers stop; queued old packets
	// cannot seed or inherit association across that capture gap. An unchanged
	// transport peer does not call restart and preserves the existing epoch.
	if err := m.retireCaptureSource(false); err != nil {
		return err
	}
	logger.Debug("Starting new capture with updated filters")
	return m.start(dynamicFilters)
}

// PublishInitialCapturePolicy discards prepolicy work only while it owns an
// output that has never been exposed to a consumer. It reserves that ownership
// before stopping sources, joins them, discards through an exact merger marker,
// and publishes before opening replacement receiving handles. Active consumers
// must instead drain through their coordinator and use PublishCapturePolicy.
// The callback must not reenter capture lifecycle methods or call Receive.
func (m *Manager) PublishInitialCapturePolicy(filters []*management.Filter, publish func() error) (err error) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := m.checkAdmission(); err != nil {
		return err
	}
	if publish == nil {
		return errors.New("initial capture policy publication callback is required")
	}
	effective, _, err := m.validateCaptureFiltersLocked(filters)
	if err != nil {
		return err
	}
	if len(m.offlineFiles) > 0 && m.captureDone != nil {
		return errors.New("finite offline capture requires filters before activation")
	}
	if err := m.mainCtx.Err(); err != nil {
		return err
	}
	var reservation *capture.InitialPacketDiscard
	if m.packetBuffer != nil {
		reservation, err = m.packetBuffer.ReserveInitialDiscard()
		if err != nil {
			return fmt.Errorf("reserve initial capture output: %w", err)
		}
		defer func() { err = errors.Join(err, reservation.Close()) }()
	}
	started := m.captureDone != nil
	ctx, cancel := context.WithTimeout(m.mainCtx, 5*time.Second)
	defer cancel()
	if started {
		if err := m.quiesce(ctx); err != nil {
			return fmt.Errorf("join capture before initial policy publication: %w", err)
		}
		if err := m.retireCaptureSource(true); err != nil {
			return err
		}
	}
	if reservation != nil {
		discarded, err := reservation.Discard(ctx)
		if err != nil {
			return fmt.Errorf("discard prepolicy capture packets: %w", err)
		}
		logger.Debug("Discarded prepolicy capture packets", "packets", discarded)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.withAdmissionCommit(publish); err != nil {
		return fmt.Errorf("publish initial capture policy: %w", err)
	}
	// Release output ownership before any fallible native startup. A consumer
	// beginning now can only observe the already published application policy.
	if reservation != nil {
		if err := reservation.Close(); err != nil {
			return err
		}
	}
	if !started {
		return nil
	}
	if err := m.start(effective); err != nil {
		return fmt.Errorf("start initial published capture policy: %w", err)
	}
	return nil
}

// ApplyInitialFilters is the compatibility installation API. It uses exact
// startup-owned discard, but callers that publish application policy separately
// do not obtain PublishInitialCapturePolicy's combined publication ordering.
func (m *Manager) ApplyInitialFilters(filters []*management.Filter) error {
	return m.PublishInitialCapturePolicy(filters, func() error { return nil })
}

// Stop stops packet capture
func (m *Manager) Stop() {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.initialLanes = nil
	if m.captureCancel != nil {
		m.captureCancel()
	}
	if m.captureDone != nil {
		select {
		case <-m.captureDone:
		case <-time.After(5 * time.Second):
			logger.Error("Timed out waiting for packet capture to stop before closing buffer")
			return
		}
	}
	m.resultMu.Lock()
	generation := m.activeGeneration
	m.resultMu.Unlock()
	m.retryGenerationOfflineCleanup(generation)
	if m.packetBuffer != nil {
		m.packetBuffer.Close()
	}
}

// Quiesce stops the current capture generation and waits until no producer can
// enqueue another packet. The shared PacketBuffer remains open for draining
// across an analysis-policy boundary.
func (m *Manager) Quiesce(ctx context.Context) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	return m.quiesce(ctx)
}

func (m *Manager) quiesce(ctx context.Context) error {
	if m.captureCancel != nil {
		m.captureCancel()
	}
	if m.captureDone == nil {
		return nil
	}
	select {
	case <-m.captureDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// buildProcessorPortExclusionFilter builds a BPF filter to exclude the processor communication port.
// This prevents the hunter from capturing its own gRPC traffic to the processor.
// Returns empty string if no processor address is configured.
func (m *Manager) buildProcessorPortExclusionFilter() string {
	if len(m.processors) > 0 {
		m.processorPeersMu.RLock()
		defer m.processorPeersMu.RUnlock()
		var exclusions []string
		seen := make(map[string]bool)
		for _, endpoint := range m.processors {
			_, port, err := net.SplitHostPort(endpoint.Address)
			if err != nil {
				continue
			}
			for _, host := range m.processorPeers[endpoint.Address] {
				clause := fmt.Sprintf("(tcp and host %s and port %s)", host.String(), port)
				if !seen[clause] {
					exclusions = append(exclusions, clause)
					seen[clause] = true
				}
			}
		}
		if len(exclusions) == 0 {
			return ""
		}
		return "not (" + strings.Join(exclusions, " or ") + ")"
	}
	if m.processorAddr == "" {
		return ""
	}

	port := bpfutil.ExtractPortFromAddr(m.processorAddr)
	if port == "" {
		return ""
	}

	// Build exclusion filter for the processor port
	// Both data and management gRPC connections use the same port
	return fmt.Sprintf("not port %s", port)
}

// PrepareProcessor refreshes scoped communication exclusions before an endpoint
// is contacted. Unreachable DNS candidates cannot leave an unexcluded active
// sender; their setup fails and selection advances to another endpoint.
func (m *Manager) PrepareProcessor(ctx context.Context, endpoint failover.Endpoint, filters []*management.Filter) error {
	if err := m.checkAdmission(); err != nil {
		return err
	}
	if len(m.offlineFiles) > 0 {
		return nil
	}
	if len(m.processors) == 0 {
		return nil
	}
	host, _, err := net.SplitHostPort(endpoint.Address)
	if err != nil {
		return fmt.Errorf("processor exclusion address: %w", err)
	}
	var addresses []netip.Addr
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		addresses = []netip.Addr{address}
	} else {
		addresses, err = m.resolveProcessor(ctx, host)
		if err != nil {
			return fmt.Errorf("resolve processor exclusion for %s: %w", host, err)
		}
	}
	var normalized []netip.Addr
	for _, address := range addresses {
		if address.IsValid() {
			normalized = append(normalized, address.Unmap().WithZone(""))
		}
	}
	if len(normalized) == 0 {
		return fmt.Errorf("processor exclusion for %s resolved no addresses", host)
	}
	if err := m.checkAdmission(); err != nil {
		return err
	}
	m.processorPeersMu.Lock()
	previous := m.processorPeers[endpoint.Address]
	changed := len(previous) != len(normalized)
	if !changed {
		for i := range previous {
			if previous[i] != normalized[i] {
				changed = true
				break
			}
		}
	}
	m.processorPeers[endpoint.Address] = normalized
	m.processorPeersMu.Unlock()
	if changed {
		if err := m.restart(filters); err != nil {
			m.processorPeersMu.Lock()
			m.processorPeers[endpoint.Address] = previous
			m.processorPeersMu.Unlock()
			return fmt.Errorf("refresh processor capture exclusions: %w", err)
		}
	}
	return nil
}

// buildCombinedBPFFilter builds a combined BPF filter from config and dynamic filters
func (m *Manager) buildCombinedBPFFilter(filters []*management.Filter) string {
	exclusion := ""
	if len(m.offlineFiles) == 0 {
		exclusion = m.buildProcessorPortExclusionFilter()
	}
	return m.buildCaptureBPFFilter(filters, exclusion)
}

// CapturePolicyEquivalent compares clauses applied to the original frame.
// The transport exclusion is independent of the changing managed filters.
func (m *Manager) CapturePolicyEquivalent(previous, current []*management.Filter) bool {
	return m.offlineCapturePredicate(previous).Equal(m.offlineCapturePredicate(current))
}

func (m *Manager) liveCapturePredicate(filters []*management.Filter) *bpfutil.Predicate {
	predicate := m.offlineCapturePredicate(filters)
	if exclusion := m.buildProcessorPortExclusionFilter(); exclusion != "" {
		predicate.All = append(predicate.All, exclusion)
	}
	return predicate
}

func (m *Manager) remoteBPFPatterns(filters []*management.Filter) []string {
	var patterns []string

	for _, filter := range filters {
		if filter == nil || !filter.Enabled || !sharedfilter.IsDistributedFilter(filter) ||
			(len(filter.TargetHunters) > 0 && (m.hunterID == "" || !slices.Contains(filter.TargetHunters, m.hunterID))) {
			continue
		}

		if filter.Type == management.FilterType_FILTER_BPF && filter.Pattern != "" {
			patterns = append(patterns, filter.Pattern)
		}
	}

	return patterns
}

func (m *Manager) offlineCapturePredicate(filters []*management.Filter) *bpfutil.Predicate {
	predicate := &bpfutil.Predicate{Any: m.remoteBPFPatterns(filters)}
	// Clause order cannot change which independently evaluated programs match.
	slices.Sort(predicate.Any)
	predicate.Any = slices.Compact(predicate.Any)
	if m.baseFilter != "" {
		predicate.All = []string{m.baseFilter}
	}
	return predicate
}

func (m *Manager) buildCaptureBPFFilter(filters []*management.Filter, processorExclusion string) string {
	var dynamicFilters []string
	for _, pattern := range m.remoteBPFPatterns(filters) {
		dynamicFilters = append(dynamicFilters, "("+pattern+")")
	}

	// Build final filter
	var finalFilter string

	if len(dynamicFilters) == 0 {
		// No dynamic filters - combine base filter with processor exclusion
		if m.baseFilter != "" && processorExclusion != "" {
			// Both base filter and processor exclusion
			finalFilter = fmt.Sprintf("(%s) and (%s)", m.baseFilter, processorExclusion)
		} else if m.baseFilter != "" {
			// Only base filter
			finalFilter = m.baseFilter
		} else if processorExclusion != "" {
			// Only processor exclusion
			finalFilter = processorExclusion
		}
		// else: no filters at all, finalFilter stays empty
	} else {
		// Combine dynamic filters with OR (capture matching ANY dynamic filter)
		dynamicPart := strings.Join(dynamicFilters, " or ")

		// Build combined filter with base filter and processor exclusion
		var exclusionPart string
		if m.baseFilter != "" && processorExclusion != "" {
			exclusionPart = fmt.Sprintf("(%s) and (%s)", m.baseFilter, processorExclusion)
		} else if m.baseFilter != "" {
			exclusionPart = m.baseFilter
		} else if processorExclusion != "" {
			exclusionPart = processorExclusion
		}

		if exclusionPart != "" {
			// Combine with base filter and processor exclusion using AND
			// Logic: (dynamic filters) AND (base exclusions) AND (processor exclusion)
			// Example: (port 443 or port 5060) and (not port 8080) and (not port 55555)
			finalFilter = fmt.Sprintf("(%s) and (%s)", dynamicPart, exclusionPart)
		} else {
			// No base filter or processor exclusion - just use dynamic filters
			finalFilter = dynamicPart
		}
	}

	return finalFilter
}

// CaptureBoundary distinguishes queued packets from a previous capture configuration.
func (m *Manager) CaptureBoundary() time.Time {
	return m.CaptureReopenBoundary().At
}

// CaptureReopenBoundary samples the reopen and its currently activated source
// in one read, including the interval between retirement and new readiness.
func (m *Manager) CaptureReopenBoundary() clockdomain.CaptureBoundary {
	return admissionValue(m.admission.state.Load()).boundary
}

// captureGeneration is the local owner token, independent of optional physical
// observation identity. All result fields are protected by Manager.resultMu.
type captureGeneration struct {
	cleanupMu             sync.Mutex
	ctx                   context.Context
	done                  chan struct{}
	callback              func(error)
	reported, finished    bool
	callbackDone          chan struct{}
	finalError            error
	compiler              *capture.CaptureCompilerLease
	offlineFragments      capture.OfflineFragmentDiagnostics
	offlineFragmentsKnown bool
	fragmentEpoch         string
	fragments             *management.FragmentTelemetry
}

// SetOriginalRecordHandler replaces the observer for future capture generations.
// Active readers retain their snapshotted callback. The callback must be
// thread-safe and nonblocking, and must not enter capture lifecycle methods.
func (m *Manager) SetOriginalRecordHandler(callback func()) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.captureOptions.OnOriginalRecord = callback
}

// SetTerminalErrorHandler affects future generations only. The callback must
// not block or enter Start/Restart/Stop/Quiesce: those may be joining its owner.
func (m *Manager) SetTerminalErrorHandler(callback func(error)) {
	m.resultMu.Lock()
	m.onTerminalError = callback
	m.resultMu.Unlock()
}
func (m *Manager) reportGenerationError(generation *captureGeneration, err error) {
	if err == nil {
		return
	}
	m.resultMu.Lock()
	if generation != m.activeGeneration || generation.finished || generation.reported {
		m.resultMu.Unlock()
		return
	}
	generation.reported = true
	generation.callbackDone = make(chan struct{})
	callback, done := generation.callback, generation.callbackDone
	m.resultMu.Unlock()
	defer close(done)
	if callback != nil {
		callback(err)
	}
}
func (m *Manager) finishGeneration(generation *captureGeneration) {
	m.resultMu.Lock()
	generation.finished = true
	generation.compiler = nil
	callbackDone := generation.callbackDone
	m.resultMu.Unlock()
	// The shared reader calls synchronously; also protect against a concurrently
	// reporting owner without holding the result lock while its callback finishes.
	if callbackDone != nil {
		<-callbackDone
	}
}
func captureCancellationOnly(err error) bool {
	if err == nil {
		return false
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		causes := wrapped.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !captureCancellationOnly(cause) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return captureCancellationOnly(wrapped.Unwrap())
	default:
		return err == context.Canceled || err == context.DeadlineExceeded
	}
}

// Completion is a snapshot of one capture owner, independent of later starts.
// Done closes only after readers, consumers, cleanup and fault callbacks join.
type Completion struct {
	manager    *Manager
	generation *captureGeneration
}

// IsOffline reports the immutable source selection copied during construction.
// Connection owners use it to keep file replay separate from live authority.
func (m *Manager) IsOffline() bool { return len(m.offlineFiles) != 0 }

// Completion snapshots the current generation, or returns nil before launch.
func (m *Manager) Completion() *Completion {
	m.resultMu.Lock()
	defer m.resultMu.Unlock()
	if m.activeGeneration == nil {
		return nil
	}
	return &Completion{manager: m, generation: m.activeGeneration}
}

// OfflineFragmentDiagnostics returns the final detached summary of the current
// physical pass. Availability requires an actual scan, not header preflight.
func (m *Manager) OfflineFragmentDiagnostics() (capture.OfflineFragmentDiagnostics, bool) {
	m.resultMu.Lock()
	defer m.resultMu.Unlock()
	if m.activeGeneration == nil {
		return capture.OfflineFragmentDiagnostics{}, false
	}
	return m.activeGeneration.offlineFragments, m.activeGeneration.offlineFragmentsKnown
}

// FragmentTelemetry snapshots the active physical capture owner. Its epoch is
// independent of the longer-lived source counters and delivery registration.
func (m *Manager) FragmentTelemetry() *management.FragmentTelemetry {
	m.resultMu.Lock()
	defer m.resultMu.Unlock()
	if m.activeGeneration == nil || m.activeGeneration.fragments == nil {
		return nil
	}
	return proto.Clone(m.activeGeneration.fragments).(*management.FragmentTelemetry)
}

func (m *Manager) recordFragmentGeneration(generation *captureGeneration, mode string, summary capture.FragmentDiagnostics) {
	m.resultMu.Lock()
	defer m.resultMu.Unlock()
	if m.activeGeneration == generation && !generation.finished {
		generation.fragments = fragmenttelemetry.ToProto(generation.fragmentEpoch, mode, summary)
	}
}

// OfflineFragmentDiagnostics remains attached to this completion after later
// passes replace the manager's active generation.
func (c *Completion) OfflineFragmentDiagnostics() (capture.OfflineFragmentDiagnostics, bool) {
	c.manager.resultMu.Lock()
	defer c.manager.resultMu.Unlock()
	return c.generation.offlineFragments, c.generation.offlineFragmentsKnown
}

// Done closes after this generation and its callbacks have joined.
func (c *Completion) Done() <-chan struct{} { return c.generation.done }

// Wait returns the joined source result. Finite files return nil for clean EOF
// and a context error for explicit owner cancellation. Live capture mirrors the
// checked reader result, where intentional cancellation is currently nil.
// A canceled wait does not stop the generation; Quiesce owns that operation.
func (c *Completion) Wait(ctx context.Context) error {
	select {
	case <-c.generation.done:
	default:
		select {
		case <-c.generation.done:
		case <-ctx.Done():
			select {
			case <-c.generation.done:
			default:
				return ctx.Err()
			}
		}
	}
	c.manager.resultMu.Lock()
	defer c.manager.resultMu.Unlock()
	return c.generation.finalError
}

func (m *Manager) setGenerationResult(g *captureGeneration, err error) {
	m.resultMu.Lock()
	g.finalError = err
	m.resultMu.Unlock()
}

// The checked runner has joined its readers before exposing a failed cleanup
// owner. Keep that owner in the generation result while retrying; even a
// successful retry must not erase the source failure observed by Completion.
func (m *Manager) retryGenerationOfflineCleanup(g *captureGeneration) {
	if g == nil {
		return
	}
	g.cleanupMu.Lock()
	defer g.cleanupMu.Unlock()
	m.resultMu.Lock()
	err := g.finalError
	m.resultMu.Unlock()
	if err := capture.RetryOfflineCleanup(err); err != nil {
		logger.Error("Offline capture cleanup retry failed", "error", err)
	}
}

func (m *Manager) validateFragmentRetention() error {
	if !m.captureOptions.RetainFragmentOriginals && !m.captureOptions.RetainLiveTCPFragmentOriginals {
		return nil
	}
	if !m.captureOptions.ReassembleIPFragments {
		return errors.New("hunter fragment originals require IP reassembly")
	}
	if !m.IsOffline() && (m.hunterID == "" || m.fragmentApplicationPolicy == nil) {
		return errors.New("live fragment retention requires an observation identity and application policy generation")
	}
	return nil
}

func (m *Manager) validateOfflineConfig() error {
	if m.captureOptions.RetainLiveTCPOriginals && (m.IsOffline() || m.hunterID == "" || m.fragmentApplicationPolicy == nil) {
		return errors.New("live TCP SIP originals require a live observation identity and application policy generation")
	}
	if err := m.validateFragmentRetention(); err != nil {
		return err
	}
	if m.captureOptions.OfflineReaderLimits != nil && len(m.offlineFiles) == 0 {
		return errors.New("offline reader limits require offline files")
	}
	if m.captureOptions.OfflinePace && len(m.offlineFiles) == 0 {
		return errors.New("timestamp pacing requires offline files")
	}
	if len(m.offlineFiles) == 0 {
		return nil
	}
	if m.hunterID == "" {
		return errors.New("finite offline capture requires hunter identity")
	}
	if _, err := observationscope.New(observationscope.Facts{NodeID: m.hunterID}); err != nil {
		return errors.New("offline capture identity is not representable")
	}
	if _, err := m.captureOptions.IPv4Defrag.Resolve(); err != nil {
		return fmt.Errorf("offline IPv4 configuration: %w", err)
	}
	if _, err := m.captureOptions.IPv6Defrag.Resolve(); err != nil {
		return fmt.Errorf("offline IPv6 configuration: %w", err)
	}
	if m.captureOptions.ESPConfig != nil {
		if err := m.captureOptions.ESPConfig.Validate(); err != nil {
			return err
		}
	}
	if len(m.interfaces) > 0 || m.captureInterfaces != nil {
		return errors.New("offline files conflict with live capture sources")
	}
	maxFiles, err := capture.OfflineSourceArgumentLimit(m.captureOptions.OfflineReaderLimits)
	if err != nil {
		return err
	}
	if uint64(len(m.offlineFiles)) > uint64(maxFiles) {
		return fmt.Errorf("offline capture supports at most %d sources", maxFiles)
	}
	if m.captureOptions.Snaplen != 0 || m.captureOptions.Promiscuous != nil || m.captureOptions.KernelBufferBytes != nil || m.captureOptions.FilterInstaller != nil {
		return errors.New("offline files do not support live capture options")
	}
	for _, path := range m.offlineFiles {
		if path == "" {
			return errors.New("offline source path is empty")
		}
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("inspect offline source: %w", err)
		}
		if !info.Mode().IsRegular() {
			return errors.New("offline source must be a regular file")
		}
	}
	return nil
}

// startOffline launches one source owner. It never implicitly rewinds a pass.
// Requires lifecycleMu, like the live start path.
func (m *Manager) startOffline(effective []*management.Filter) error {
	if err := m.checkAdmission(); err != nil {
		return err
	}
	if m.admissionAllowed != nil && !m.admissionAllowed() {
		return packetspool.ErrDestinationBlocked
	}
	if m.captureDone != nil && !m.offlineNextPrepared {
		return errors.New("finite offline capture cannot be started again")
	}
	predicate := m.offlineCapturePredicate(effective)
	if m.offlineNextPrepared && !predicate.Equal(m.offlinePredicate) {
		return errors.New("finite offline capture cannot change capture policy between passes")
	}
	if err := m.prepareBuffer(); err != nil {
		return err
	}
	m.offlineNextPrepared = false
	m.offlinePredicate = predicate
	m.captureCtx, m.captureCancel = context.WithCancel(m.mainCtx)
	if err := m.publishCaptureCancellation(); err != nil {
		return err
	}
	if err := m.publishCaptureEpoch(nil); err != nil {
		m.captureCancel()
		return err
	}
	generation := &captureGeneration{ctx: m.captureCtx, done: make(chan struct{})}
	m.resultMu.Lock()
	generation.callback = m.onTerminalError
	m.activeGeneration = generation
	m.resultMu.Unlock()
	m.captureDone = generation.done
	options := m.captureOptions.Clone()
	options.OfflinePredicate = predicate
	ready := make(chan error, 1)
	options.OnCaptureActivation = func(epoch string) error {
		err := m.withAdmissionCommit(func() error {
			if epoch == "" {
				return errors.New("capture activation epoch is unavailable")
			}
			m.resultMu.Lock()
			defer m.resultMu.Unlock()
			if err := m.checkAdmission(); err != nil {
				return err
			}
			if err := generation.ctx.Err(); err != nil {
				return err
			}
			if m.activeGeneration != generation || generation.finished {
				return errors.New("capture activation generation is no longer current")
			}
			if err := m.publishCaptureEpoch(&epoch); err != nil {
				return err
			}
			generation.fragmentEpoch = epoch
			return nil
		})
		if err == nil {
			ready <- nil
		}
		return err
	}
	options.OnRuntimeError = func(err error) { m.reportGenerationError(generation, err) }
	options.OnOfflineFragmentDiagnostics = func(summary capture.OfflineFragmentDiagnostics) {
		m.resultMu.Lock()
		defer m.resultMu.Unlock()
		generation.offlineFragments, generation.offlineFragmentsKnown = summary, true
		generation.fragments = fragmenttelemetry.ToProto(generation.fragmentEpoch, fragmenttelemetry.ModeOfflineFinal, summary)
	}
	buffer := m.packetBuffer
	paths := append([]string(nil), m.offlineFiles...)
	go func() {
		defer close(generation.done)
		activated := false
		activation := options.OnCaptureActivation
		options.OnCaptureActivation = func(epoch string) error { err := activation(epoch); activated = err == nil; return err }
		options.OnOfflineObservationComplete = func(at time.Time, known bool) {
			m.resultMu.Lock()
			defer m.resultMu.Unlock()
			m.finalObservation, m.finalObservationKnown = at, known
		}
		err := capture.RunOfflineSourceOrderStream(generation.ctx, paths, "", options, func(ctx context.Context, packets <-chan capture.PacketInfo) error {
			for packet := range packets {
				if err := buffer.SendBlockingContext(ctx, packet); err != nil {
					if !captureCancellationOnly(err) {
						m.reportGenerationError(generation, err)
					}
					return err
				}
			}
			return nil
		})
		if !activated {
			ready <- err
		} else if err != nil && !captureCancellationOnly(err) {
			m.reportGenerationError(generation, err)
		}
		buffer.CloseInputs()
		m.setGenerationResult(generation, err)
		m.finishGeneration(generation)
	}()
	if err := <-ready; err != nil {
		m.captureCancel()
		<-generation.done
		return fmt.Errorf("initialize offline capture: %w", err)
	}
	// Successful readiness means the source published its epoch and could
	// enqueue packets. A later stop fences new input and leaves accepted work
	// to the finite capture drain.
	return nil
}

// FinalObservationTime is consumed only after the finite packet output drains.
func (m *Manager) FinalObservationTime() (time.Time, bool) {
	m.resultMu.Lock()
	defer m.resultMu.Unlock()
	return m.finalObservation, m.finalObservationKnown
}
