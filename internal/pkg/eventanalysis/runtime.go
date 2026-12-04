// Package eventanalysis provides the shared, stateful normalized-event analysis
// runtime used by processor, tap, sniff, and local capture frontends.
package eventanalysis

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/conntrack"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/dhcp"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	emailparser "github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/fileanalysis"
	"github.com/endorses/lippycat/internal/pkg/flowid"
	"github.com/endorses/lippycat/internal/pkg/inventory"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/ntp"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

// Source identifies the analysis authority and capture provenance for an input.
type Source struct {
	// nativeLive marks locally captured live input only, after provenance selection.
	nativeLive bool
	// NativeTCPDNSCompleted suppresses DNS application output from selected
	// local packets when the native validated-message owner publishes it.
	NativeTCPDNSCompleted bool
	// NativeHTTPRequests suppresses the raw-derived request product only.
	NativeHTTPRequests bool
	// NativeSMTPCompletions suppresses raw-derived SMTP messages and files only.
	NativeSMTPCompletions bool
	// NativeTLSClientHellos suppresses only the raw-derived client product.
	NativeTLSClientHellos bool
	// ObservationScope is a supplied local capture fact, never an authorization
	// or a replacement for the analysis runtime's current correlation keys.
	ObservationScope observationscope.Scope
	// CheckedEncapsulationScope is the independently checked complete packet
	// path. It never rewrites supplied immutable observation facts.
	CheckedEncapsulationScope                       observationscope.Scope `json:"-"`
	NodeID, CaptureSource, InterfaceName, InputFile string
	ProducerSessionID                               string
	CaptureEpoch                                    string
	InterfaceIndex                                  uint32
	ProcessorNodeIDs                                []string
	CaptureScope                                    events.CaptureScope
	Partial                                         bool
}

// Config controls bounded analysis state. Dispatcher lifecycle remains owned by
// the caller so sinks can be registered before it is started.
type Config struct {
	// OnCountersSaturated observes the first direct runtime/SSH counter overflow.
	// It runs after the sticky flag is set, under Runtime.mu; it must not block
	// or re-enter the runtime. Reset, snapshots and exact maxima never call it.
	OnCountersSaturated func()
	// OnRetentionCountersSaturated observes the first retention-ledger counter
	// overflow in this runtime. It runs under Runtime.mu after nested parser and
	// ledger locks have been released; it must not block or re-enter the runtime.
	// Snapshots, Reset and exact maxima do not independently trigger it.
	OnRetentionCountersSaturated func()
	// OnAssociationCountersSaturated observes the first DHCP/NTP diagnostic
	// overflow in this runtime. It runs under Runtime.mu after nested tracker
	// locks unwind; it must not block or re-enter the runtime. Snapshots never
	// notify. Replacing an association tracker does not clear this observation.
	OnAssociationCountersSaturated func()
	// Policy is an owned snapshot; nil selects finite defaults.
	Policy *eventconfig.Config
	// AnalysisEpoch is the producer session identity when available.
	AnalysisEpoch      string
	DetectorNodeID     string
	DetectorGeneration string
	// OnLocalNotice is invoked only for newly produced findings, never ingress.
	// It must admit work without blocking packet processing.
	OnLocalNotice            func(events.NoticeEvent) error
	DisableDNSNotices        bool
	DNSNoticeAuthority       func() bool
	Dispatcher               *events.Dispatcher
	Flow                     flowid.Config
	Connections              conntrack.Config
	Files                    fileanalysis.Config
	IncludeHTTPHeaders       bool
	HTTP                     *HTTPConfig
	SMTP                     *SMTPConfig
	DNS                      *DNSConfig
	TLS                      *TLSConfig
	IncludeEmailBodyPreview  bool
	EmailBodyPreviewMaxBytes int // Zero keeps the existing file-analysis preview bound.
	Now                      func() time.Time
	ExpiryInterval           time.Duration
	// MaxReassemblyStreams bounds actual bidirectional TCP connections in this
	// runtime. Non-positive values inherit the resolved Connections.MaxFlows.
	// At capacity, new connections are refused without flushing admitted ones.
	MaxReassemblyStreams int
	// LiveExpiry advances connection expiry by local elapsed time when capture is
	// idle, anchored to the latest capture timestamp. Leave it disabled for
	// deterministic offline replay, where packet timestamps and EOF exclusively
	// drive the capture clock.
	LiveExpiry bool
	// LiveExpiryNow measures local elapsed time for live retention. When absent
	// the runtime uses Now. Packet and event timestamps keep their own source.
	LiveExpiryNow func() time.Time
	// NativeLiveTCPRetention binds native TCP reassembly, flow identity, connection
	// summaries and native protocol state to local elapsed time.
	// Transported and replay inputs retain their capture timelines.
	NativeLiveTCPRetention bool
	// LosslessDelivery waits for bounded dispatcher and sink queue space. It is
	// intended for deterministic offline analysis only; live callers should
	// retain the default non-blocking, drop-on-pressure behavior.
	LosslessDelivery bool
}

type Stats struct {
	// CounterEpoch identifies this runtime lifetime, including Reset and EOF.
	// Never calculate cumulative deltas across different epochs.
	CounterEpoch string
	// OwnedCountersSaturated is sticky when a direct runtime cumulative counter
	// or SSH cumulative counter overflows. Those counts then describe lower
	// bounds. Imported tracker and retention-budget populations, and all gauges,
	// are independent and explicitly outside this marker's scope.
	OwnedCountersSaturated bool
	// RetentionCountersSaturated is sticky across this runtime's retention
	// ledgers. It excludes direct runtime counters and imported trackers/gauges.
	RetentionCountersSaturated bool
	// AssociationCountersSaturated covers DHCP/NTP cumulative diagnostics only.
	// Their own epochs identify tracker replacement; gauges and association IDs
	// remain independent of diagnostic saturation.
	AssociationCountersSaturated                           bool
	ReassemblyRetention                                    AnalysisRetentionStats
	HTTPRetention                                          HTTPRetentionStats
	DNSRetention                                           DNSRetentionStats
	Observed, Emitted, Invalid, Dropped, ReassemblyEvicted uint64
	// ReassemblyAborts counts connection generations whose semantic framing
	// was irrecoverably lost; it is not a raw packet-loss count.
	ReassemblyAborts uint64
	// ReassemblyRejected counts new-connection admission attempts refused at
	// capacity, including retries; it is not a unique-packet loss count.
	ReassemblyRejected                                            uint64
	TLSClientHelloCount, TLSECHOfferedCount                       uint64
	DNSNotices, DNSSuppressed, DNSNoticeDropped, DNSActionDropped uint64
	DNS                                                           dnsparser.TunnelingStats
	DNSQueries                                                    dnsparser.CorrelationStats
	DHCP                                                          dhcp.Stats
	NTP                                                           ntp.Stats
	Inventory                                                     inventory.Stats
	SSH                                                           SSHStats
}

type runtimeClock struct {
	watermarkKnown          bool
	expiryWatermarkKnown    bool
	nextExpiryKnown         bool
	dnsCaptureKnown         bool
	watermark               time.Time
	expiryWatermark         time.Time
	captureReceivedKnown    bool
	dnsCaptureReceivedKnown bool
	captureReceived         time.Time
	dnsCaptureWatermark     time.Time
	dnsCaptureReceived      time.Time
	nextExpiry              time.Time
}

type Runtime struct {
	activeObservationOutcome      *ObservationOutcome
	retentionSaturationNotified   bool
	associationSaturationNotified bool
	preparedReplayOwner           preparedReplayOwner
	preparedReplayFinished        bool
	nativeReplaySeen              bool
	preparedSessions              map[[32]byte]*preparedSession
	runtimeClock
	clocks               map[clockdomain.Domain]runtimeClock
	domain               clockdomain.Domain
	domainGeneration     map[clockdomain.Domain]uint64
	mu                   sync.Mutex
	httpRetention        *httpRetentionBudget
	dnsRetention         *analysisRetentionBudget
	reassemblyRetention  *analysisRetentionBudget
	reassemblyRequireSYN bool
	dnsRequireSYN        bool
	httpWorkspace        uint64
	httpRequireSYN       bool
	cfg                  Config
	dhcp                 *dhcp.Tracker
	ntp                  *ntp.Associator
	generation           uint64
	inventory            *inventory.Tracker
	identity             *flowid.Cache
	connections          *conntrack.Tracker
	liveFlowClocks       liveFlowRetention
	localSourceClock     *observationclock.Clock
	tcpAssembler         *capture.TCPAssembler
	activeTCPFlows       map[reassemblyFlowKey]*applicationStream
	namespaceSource      reassemblySourceKey
	namespaceValue       string
	namespaceValid       bool
	associationKey       associationScopeKey
	associationValue     string
	associationDigest    [32]byte
	associationValid     bool
	files                *fileanalysis.Analyzer
	dnsQueries           *dnsparser.Correlator
	nextDNSGeneration    uint64
	dnsTunneling         *dnsparser.TunnelingDetector
	dnsScope             string
	closed               bool
	stats                Stats
	expiryStop           chan struct{}
	expiryDone           chan struct{}
	stopExpiry           sync.Once
}

func New(cfg Config) (*Runtime, error) {
	if cfg.EmailBodyPreviewMaxBytes < 0 {
		return nil, fmt.Errorf("email body preview limit must be non-negative")
	}
	if cfg.Dispatcher == nil {
		return nil, fmt.Errorf("event analysis dispatcher is required")
	}
	if cfg.Flow.MaxEntries <= 0 {
		cfg.Flow.MaxEntries = 100000
	}
	if cfg.Flow.IdleTimeout <= 0 {
		cfg.Flow.IdleTimeout = 5 * time.Minute
	}
	if cfg.Connections.MaxFlows <= 0 {
		cfg.Connections.MaxFlows = DefaultMaxConnections
	}
	if cfg.Connections.IdleTimeout <= 0 {
		cfg.Connections.IdleTimeout = DefaultConnectionIdleTimeout
	}
	if cfg.Connections.HalfOpenTimeout <= 0 {
		cfg.Connections.HalfOpenTimeout = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ExpiryInterval <= 0 {
		cfg.ExpiryInterval = time.Second
	}
	if cfg.MaxReassemblyStreams <= 0 {
		cfg.MaxReassemblyStreams = cfg.Connections.MaxFlows
	}
	if cfg.Policy == nil {
		defaults := eventconfig.Default()
		cfg.Policy = &defaults
	} else {
		copy := cfg.Policy.Clone()
		cfg.Policy = &copy
	}
	if cfg.DNS != nil {
		policy := cfg.Policy.EffectiveDNS()
		if policy.QueryCorrelation == nil {
			defaults := dnsparser.DefaultCorrelationConfig()
			policy.QueryCorrelation = &defaults
		}
		cfg.Policy.DNS = &policy
	}
	if err := cfg.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("event analysis policy: %w", err)
	}
	profiles := 0
	for _, enabled := range []bool{cfg.DNS != nil, cfg.HTTP != nil, cfg.TLS != nil, cfg.SMTP != nil} {
		if enabled {
			profiles++
		}
	}
	if profiles > 1 {
		return nil, fmt.Errorf("DNS, HTTP, TLS and SMTP completed-message profiles are mutually exclusive")
	}
	var smtpErr error
	cfg.SMTP, smtpErr = normalizeSMTPConfig(cfg.SMTP)
	if smtpErr != nil {
		return nil, smtpErr
	}
	if err := cfg.TLS.Validate(); err != nil {
		return nil, err
	}
	if cfg.TLS != nil {
		owned := *cfg.TLS
		owned.Ports = slices.Clone(owned.Ports)
		slices.Sort(owned.Ports)
		owned.Ports = slices.Compact(owned.Ports)
		cfg.TLS = &owned
	}
	if err := cfg.DNS.Validate(); err != nil {
		return nil, err
	}
	if cfg.DNS != nil {
		owned := *cfg.DNS
		cfg.DNS = &owned
	}
	var httpErr error
	cfg.HTTP, httpErr = normalizeHTTPConfig(cfg.HTTP)
	if httpErr != nil {
		return nil, httpErr
	}
	if cfg.AnalysisEpoch == "" {
		// Offline callers supply their deterministic producer session. Other
		// callers receive an independent capture epoch for this runtime lifetime.
		var epoch [16]byte
		if _, err := rand.Read(epoch[:]); err != nil {
			return nil, fmt.Errorf("create analysis epoch: %w", err)
		}
		cfg.AnalysisEpoch = hex.EncodeToString(epoch[:])
	}
	if cfg.DetectorGeneration == "" {
		cfg.DetectorGeneration = cfg.AnalysisEpoch
	}
	r := &Runtime{cfg: cfg, stats: Stats{CounterEpoch: rand.Text()}}
	if cfg.HTTP == nil && cfg.DNS == nil {
		r.reassemblyRetention = newAnalysisRetentionBudget(cfg.Policy.EffectiveReassembly().MaxRetainedBytes, r.recordRetentionRefusalLocked)
	}
	if cfg.DNS != nil && cfg.DNS.MaxRetainedBytes > 0 {
		r.dnsRetention = newAnalysisRetentionBudget(cfg.DNS.MaxRetainedBytes, r.recordRetentionRefusalLocked)
	}
	if cfg.HTTP != nil && cfg.HTTP.MaxRetainedBytes > 0 {
		workspace, err := HTTPFramingReservation(*cfg.HTTP)
		if err != nil {
			return nil, fmt.Errorf("HTTP retention workspace: %w", err)
		}
		r.httpWorkspace = uint64(workspace)
		r.httpRetention = newAnalysisRetentionBudget(cfg.HTTP.MaxRetainedBytes, r.recordRetentionRefusalLocked)
	}
	if err := r.resetState(); err != nil {
		return nil, err
	}
	if cfg.LiveExpiry {
		r.expiryStop = make(chan struct{})
		r.expiryDone = make(chan struct{})
		go r.runLiveExpiry()
	}
	return r, nil
}

func (r *Runtime) liveExpiryNow() time.Time {
	if r.localSourceClock != nil {
		return r.localSourceClock.Now()
	}
	if r.cfg.LiveExpiryNow != nil {
		return r.cfg.LiveExpiryNow()
	}
	return r.cfg.Now()
}

func (r *Runtime) runLiveExpiry() {
	defer close(r.expiryDone)
	ticker := time.NewTicker(r.cfg.ExpiryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			r.expireIdleWithClock(r.liveExpiryNow)
		case <-r.expiryStop:
			return
		}
	}
}

func (r *Runtime) stopLiveExpiry() {
	if r.expiryStop == nil {
		return
	}
	r.stopExpiry.Do(func() { close(r.expiryStop) })
	<-r.expiryDone
}

func (r *Runtime) resetState() error {
	var err error
	r.dhcp, err = dhcp.NewTrackerWithCounterObserver(r.cfg.Policy.DHCP, r.recordAssociationCountersSaturatedLocked)
	if err != nil {
		return fmt.Errorf("initialize DHCP association: %w", err)
	}
	r.ntp, err = ntp.NewAssociatorWithCounterObserver(r.cfg.Policy.NTP, r.recordAssociationCountersSaturatedLocked)
	if err != nil {
		return fmt.Errorf("initialize NTP association: %w", err)
	}
	r.inventory, err = inventory.New(r.cfg.Policy.Inventory)
	if err != nil {
		return fmt.Errorf("initialize inventory: %w", err)
	}
	r.resetClocks()
	r.generation++
	r.identity, err = flowid.NewCache(r.cfg.Flow)
	if err != nil {
		return fmt.Errorf("initialize flow identity: %w", err)
	}
	r.connections, err = conntrack.New(r.cfg.Connections)
	if err != nil {
		return fmt.Errorf("initialize connection tracking: %w", err)
	}
	r.files, err = fileanalysis.New(r.cfg.Files)
	if err != nil {
		return fmt.Errorf("initialize file analysis: %w", err)
	}
	if policy := r.cfg.Policy.EffectiveDNS(); policy.QueryCorrelation != nil {
		r.dnsQueries, err = dnsparser.NewCorrelator(*policy.QueryCorrelation)
		if err != nil {
			return fmt.Errorf("initialize DNS correlation: %w", err)
		}
	}
	if r.dnsTunneling != nil {
		r.dnsTunneling.Stop()
		r.dnsTunneling = nil
	}
	policy := r.cfg.Policy.EffectiveDNS()
	if policy.DetectTunneling && !r.cfg.DisableDNSNotices {
		r.dnsTunneling = dnsparser.NewTunnelingDetector(policy.Detector)
		r.dnsTunneling.SetAlertConfig(dnsparser.AlertConfig{Threshold: policy.Threshold, Debounce: policy.Debounce})
	}
	r.resetReassembly()
	r.nextExpiry = time.Time{}
	return nil
}

// ObserveCaptured analyzes protobuf-backed analyzer output and the original
// packet bytes. Live/default delivery never blocks on dispatcher capacity;
// lossless offline delivery may wait for sinks to drain.
func (r *Runtime) ObserveCaptured(source Source, packets []*data.CapturedPacket) error {
	_, err := r.observeCapturedBatch(source, packets, false, nil)
	return err
}

// ObserveCapturedAccepted reports per-packet analysis ownership. Each valid
// record advances selected-domain expiry before state lookup. Acceptance does
// not guarantee delivery to each optional asynchronous output sink.
func (r *Runtime) ObserveCapturedAccepted(source Source, packets []*data.CapturedPacket) ([]bool, error) {
	return r.observeCapturedBatch(source, packets, true, nil)
}

// ObserveReceivedUDPFragments analyzes one received logical UDP datagram with
// verified physical counters. The ordinary remote clock and protocol owners
// see the completing datagram once.
func (r *Runtime) ObserveReceivedUDPFragments(source Source, packet *data.CapturedPacket, fragments *capture.VerifiedUDPFragments) error {
	if fragments != nil && fragments.FiniteOriginals() != nil {
		return fmt.Errorf("received UDP fragments require a verified live group")
	}
	_, err := r.observeCapturedBatch(source, []*data.CapturedPacket{packet}, false, fragments)
	return err
}

func (r *Runtime) observeCapturedBatch(source Source, packets []*data.CapturedPacket, collect bool, fragments *capture.VerifiedUDPFragments) ([]bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	restore := r.selectDomain(clockdomain.Live)
	defer restore()
	if r.closed {
		return nil, fmt.Errorf("event analysis runtime is closed")
	}
	var accepted []bool
	if collect {
		accepted = make([]bool, len(packets))
	}
	var firstErr error
	invalid := 0
	var newest time.Time
	newestKnown := false
	for index, raw := range packets {
		ts, err := r.observeDecodedCaptured(source, raw, "", nil, nil, fragments)
		if err != nil {
			r.addOwnedCounter(&r.stats.Invalid, 1)
			invalid++
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if collect {
			accepted[index] = true
		}
		if !newestKnown || ts.After(newest) {
			newest = ts
			newestKnown = true
		}
	}
	if newestKnown {
		r.expireAfterBatch(newest)
	}
	if invalid > 0 {
		return accepted, fmt.Errorf("analyze captured packets: %d of %d invalid: %w", invalid, len(packets), firstErr)
	}
	return accepted, nil
}

// ObservePacket adapts local capture through the existing protocol analyzers
// before entering the canonical stateful path.
func (r *Runtime) ObservePacket(source Source, info capture.PacketInfo) error {
	_, err := r.ObservePacketWithOutcome(source, info)
	return err
}

// ObservationOutcome describes actual work during one serialized observation,
// including its synchronous expiry. Refusals count reservation attempts, not
// packets, messages or delivery sequence ranges. Diagnostic snapshots do not
// participate in this result.
type ObservationOutcome struct {
	RetentionRefusals uint64
	// RetentionRefusalsSaturated marks a nonzero lower bound if the operation's
	// actual refusal count cannot be represented. It is not a diagnostic delta.
	RetentionRefusalsSaturated bool
}

// ObservePacketWithOutcome retains ObservePacket behavior and reports actual
// retention refusals, including multiple independent attempts for one input.
func (r *Runtime) ObservePacketWithOutcome(source Source, info capture.PacketInfo) (ObservationOutcome, error) {
	return r.observeNativePacketWithOutcome(source, info, nil)
}

// ObservePacketWithVerifiedUDPFragments analyzes one selected local datagram.
// The caller supplies the path and physical projection from the same verifier,
// and owns admission, capture scope and the lifetime of the physical group.
func (r *Runtime) ObservePacketWithVerifiedUDPFragments(source Source, info capture.PacketInfo, fragments *capture.VerifiedUDPFragments) (ObservationOutcome, error) {
	if err := validateNativeUDPProjection(source, info, fragments); err != nil {
		return ObservationOutcome{}, err
	}
	return r.observeNativePacketWithOutcome(source, info, fragments)
}

func (r *Runtime) observeNativePacketWithOutcome(source Source, info capture.PacketInfo, fragments *capture.VerifiedUDPFragments) (outcome ObservationOutcome, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	previous := r.activeObservationOutcome
	r.activeObservationOutcome = &outcome
	defer func() { r.activeObservationOutcome = previous }()
	err = r.observePacketLocked(source, info, false, fragments)
	return outcome, err
}

func (r *Runtime) observePacketLocked(source Source, info capture.PacketInfo, prepared bool, fragments *capture.VerifiedUDPFragments, preparedDomain ...clockdomain.Domain) error {
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	if info.Packet == nil {
		r.addOwnedCounter(&r.stats.Invalid, 1)
		return fmt.Errorf("capture packet is required")
	}
	if source.InterfaceName == "" {
		source.InterfaceName = info.Interface
	}
	if source.InterfaceIndex == 0 {
		if info.SourcePath != "" {
			source.InterfaceIndex = info.SourceInterfaceID
		} else {
			source.InterfaceIndex = capture.CaptureInterfaceIndex(info.Packet)
		}
	}
	if source.InputFile == "" {
		source.InputFile = info.SourcePath
	}
	if !source.ObservationScope.Available() {
		source.ObservationScope = info.ObservationScope
		if !source.ObservationScope.Available() {
			source.ObservationScope = capture.PacketObservationScope(info.Packet)
		}
	}
	if prepared || fragments == nil {
		var err error
		source, err = sourceWithCheckedEncapsulation(source, info.NativeEncapsulationScope, info.Packet, info.LinkType, info.OriginalRecord(), info.Provenance != nil && info.Provenance.Derived)
		if err != nil {
			return err
		}
	}
	domain := infoDomain(source, info)
	if prepared && len(preparedDomain) == 1 {
		domain = preparedDomain[0]
	}
	if domain == clockdomain.Replay && !prepared {
		if err := r.admitNativeReplay(); err != nil {
			return err
		}
	}
	restore := r.selectDomain(domain)
	defer restore()
	packet := info.Packet
	var meta *data.PacketMetadata
	var protocolHint string
	var radiusMetadata *data.RADIUSObservation
	if r.transportOnlyProfile() {
		// Never ask a caller's lazy packet to decode a layer. Data/Metadata
		// expose capture facts without advancing that decoder. Our own view
		// stops at transport before the native application workspace is admitted.
		packet = gopacket.NewPacket(info.Packet.Data(), transportOnlyDecoder{info.LinkType}, gopacket.NoCopy)
		truncated := packet.Metadata().Truncated
		*packet.Metadata() = *info.Packet.Metadata()
		packet.Metadata().Truncated = packet.Metadata().Truncated || truncated
		meta = capturedTransportMetadata(packet)
		protocolHint = r.profileProtocolHint()
	} else {
		meta, protocolHint = protocolmeta.EnrichForReassembly(packet)
		// RADIUS retains native time on the sidecar below.
	}
	if meta == nil {
		r.addOwnedCounter(&r.stats.Invalid, 1)
		return fmt.Errorf("capture packet metadata enrichment failed")
	}

	timestamp := time.Time{}
	if packetMetadata := info.Packet.Metadata(); packetMetadata != nil {
		timestamp = packetMetadata.Timestamp
	}
	// Native capture time is never narrowed through the packet wire. Missing
	// physical time can still have a valid synthesized effective replay time.
	native := nativeObservationForInfo(info, timestamp)
	if source.InputFile != "" || source.ObservationScope.InputFile() != "" {
		native.supplied = true
		native.physicalKnown = info.Provenance == nil || !info.Provenance.Context.TimestampMissing
	}
	observedAt, err := r.observeDecodedCaptured(source, &data.CapturedPacket{
		Data:           info.Packet.Data(),
		TimestampNs:    0,
		LinkType:       uint32(info.LinkType),
		Metadata:       meta,
		CaptureLength:  uint32(info.Packet.Metadata().CaptureLength),
		OriginalLength: uint32(info.Packet.Metadata().Length),
		Radius:         radiusMetadata,
	}, protocolHint, packet, &native, fragments)
	if err != nil {
		r.addOwnedCounter(&r.stats.Invalid, 1)
		return err
	}
	r.expireAfterBatch(observedAt)
	return nil
}

func dnsToProto(m *types.DNSMetadata) *data.DNSMetadata {
	if m == nil {
		return nil
	}
	out := &data.DNSMetadata{TransactionId: uint32(m.TransactionID), IsResponse: m.IsResponse, Opcode: m.Opcode, ResponseCode: m.ResponseCode, Authoritative: m.Authoritative, Truncated: m.Truncated, RecursionDesired: m.RecursionDesired, RecursionAvailable: m.RecursionAvailable, AuthenticatedData: m.AuthenticatedData, CheckingDisabled: m.CheckingDisabled, QuestionCount: uint32(m.QuestionCount), AnswerCount: uint32(m.AnswerCount), AuthorityCount: uint32(m.AuthorityCount), AdditionalCount: uint32(m.AdditionalCount), QueryName: m.QueryName, QueryType: m.QueryType, QueryClass: m.QueryClass, QueryResponseTimeMs: m.QueryResponseTimeMs, CorrelatedQuery: m.CorrelatedQuery, TunnelingScore: m.TunnelingScore, EntropyScore: m.EntropyScore}
	for _, a := range m.Answers {
		out.Answers = append(out.Answers, &data.DNSAnswer{Name: a.Name, Type: a.Type, Class: a.Class, Ttl: a.TTL, Data: a.Data})
	}
	return out
}

func (r *Runtime) smtpToProto(payload []byte) *data.EmailMetadata {
	parser := emailparser.NewParser()
	metadata := &types.EmailMetadata{}
	recognized := false
	for _, line := range strings.Split(string(payload), "\n") {
		if parser.ParseLine(line, metadata, false) {
			recognized = true
		}
		parser.ParseDataHeader(line, metadata)
	}
	if !recognized && metadata.Subject == "" && metadata.MessageID == "" {
		return nil
	}
	return &data.EmailMetadata{MailFrom: metadata.MailFrom, RcptTo: append([]string(nil), metadata.RcptTo...), Subject: metadata.Subject, MessageId: metadata.MessageID}
}

func (r *Runtime) observeCapturedWithHint(source Source, raw *data.CapturedPacket, protocolHint string) (time.Time, error) {
	return r.observeDecodedCaptured(source, raw, protocolHint, nil, nil, nil)
}

// observeDecodedCaptured reuses local capture layers; transported captures are
// decoded here when no packet is available.
func (r *Runtime) observeDecodedCaptured(source Source, raw *data.CapturedPacket, protocolHint string, packet gopacket.Packet, native *nativeObservation, fragments *capture.VerifiedUDPFragments) (time.Time, error) {
	if raw == nil || raw.Metadata == nil {
		return time.Time{}, fmt.Errorf("captured packet metadata is required")
	}
	ts := time.Unix(0, raw.TimestampNs)
	supplied, physicalKnown := raw.TimestampNs != 0, raw.TimestampNs != 0
	if native != nil {
		source.nativeLive = r.separateLiveRetention()
		supplied, physicalKnown = native.supplied, native.physicalKnown
		if supplied {
			ts = native.at
		}
	}
	if !supplied {
		ts = r.cfg.Now()
	}
	inputMetadata := raw.Metadata
	if r.transportOnlyProfile() {
		// Dedicated profiles consume only captured flow facts. Discard transported
		// application projections without cloning their arbitrarily large trees.
		inputMetadata = flowOnlyMetadata(raw.Metadata)
		protocolHint = r.profileProtocolHint()
	}
	if packet == nil && raw.PacketViewRecipe != nil {
		var err error
		packet, err = packetwire.AnalysisPacket(raw)
		if err != nil {
			return time.Time{}, err
		}
	}
	if packet == nil {
		decoder := gopacket.Decoder(layers.LinkType(raw.LinkType))
		if fragments != nil {
			// These explicit raw-family DLTs have no link decoder of their own.
			switch layers.LinkType(raw.LinkType) {
			case layers.LinkTypeIPv4:
				decoder = layers.LayerTypeIPv4
			case layers.LinkTypeIPv6:
				decoder = layers.LayerTypeIPv6
			}
		}
		if r.transportOnlyProfile() {
			// Eager transport-only decoding keeps ErrorLayer/Layer/Layers safe:
			// none can later force standard-port application decoding before reservation.
			decoder = transportOnlyDecoder{decoder}
		}
		packet = gopacket.NewPacket(raw.Data, decoder, gopacket.NoCopy)
	}
	if raw.PacketViewRecipe != nil {
		recipe, err := packetwire.RecipeFromProto(raw.PacketViewRecipe)
		if err != nil {
			return time.Time{}, err
		}
		prefix, known := capture.OriginalDataEncapsulation(raw.Data, layers.LinkType(raw.LinkType), recipe)
		if !known {
			return time.Time{}, fmt.Errorf("transported original encapsulation unavailable: %w", observationscope.ErrInvalidScope)
		}
		var errScope error
		if errScope = validateCheckedEncapsulation(source.CheckedEncapsulationScope); errScope == nil && source.CheckedEncapsulationScope.Available() && source.CheckedEncapsulationScope != prefix {
			errScope = fmt.Errorf("source packet encapsulation differs from transported original: %w", observationscope.ErrInvalidScope)
		}
		if errScope != nil {
			return time.Time{}, errScope
		}
		source.CheckedEncapsulationScope = prefix
	} else if native == nil {
		var errScope error
		representative := raw.OfflineProvenance != nil && raw.OfflineProvenance.Representation == uint32(packetwire.OfflineDerivedRepresentative)
		source, errScope = sourceWithCheckedEncapsulation(source, observationscope.Scope{}, packet, layers.LinkType(raw.LinkType), nil, representative)
		if errScope != nil {
			return time.Time{}, errScope
		}
	}
	flowMetadata, supported := capturedFlowMetadata(packet, inputMetadata)
	if fragments != nil && !supported {
		return time.Time{}, fmt.Errorf("verified UDP fragments require a captured UDP flow")
	}
	if len(raw.Data) > 0 && !supported && (packet.ErrorLayer() == nil || capturedNonIPFrame(packet)) {
		// Generic capture includes non-IP frames, unsupported IP protocols, and
		// fragments without a transport header. They cannot produce flow events,
		// but their timestamps must still advance offline connection expiry.
		// Unknown non-IP EtherTypes also produce decoder errors. Keep
		// metadata-only inputs and failures decoding IP on the validation path.
		r.advanceObservation(ts, supplied, native)
		return ts, nil
	}
	// Transported captures carry interface provenance per packet. Preserve an
	// explicitly supplied source value, but fill it from the packet when the
	// batch-level source cannot describe packets from multiple interfaces.
	if source.InterfaceName == "" {
		source.InterfaceName = raw.InterfaceName
	}
	if source.InterfaceIndex == 0 {
		source.InterfaceIndex = raw.InterfaceIndex
	}
	if _, known := source.ObservationScope.ObservationDomain(); !known && raw.ObservationDomainKnown {
		// Import an explicitly supplied packet domain without replacing any
		// immutable source facts or overriding a known caller-supplied domain.
		facts := source.ObservationScope.Facts()
		facts.ObservationDomain, facts.ObservationDomainKnown = raw.ObservationDomain, true
		observedScope, err := observationscope.New(facts)
		if err != nil {
			return time.Time{}, fmt.Errorf("captured observation domain: %w", err)
		}
		source.ObservationScope = observedScope
	}
	scope := source.CaptureScope
	if scope == "" {
		scope = events.CaptureScopeFull
	}
	if len(raw.MatchedFilterIds) > 0 {
		scope = events.CaptureScopeFiltered
	}
	// Validate all flow facts before a packet-derived clock can retire other
	// owners. FlowTuple alone does not reject mixed address families or invalid
	// ICMP tuples; identity normalization must succeed without touching its cache.
	flow, err := FlowTuple(flowMetadata)
	if err != nil {
		return time.Time{}, err
	}
	if _, err := flowid.Normalize(flow); err != nil {
		return time.Time{}, err
	}
	if fragments != nil {
		src := netip.AddrPortFrom(flow.SourceAddress.Unmap(), flow.SourcePort)
		dst := netip.AddrPortFrom(flow.DestinationAddress.Unmap(), flow.DestinationPort)
		if flow.Protocol != flowid.ProtocolUDP || !fragments.Matches(src, dst) {
			return time.Time{}, fmt.Errorf("captured flow differs from verified fragmented UDP datagram")
		}
	}
	r.advanceObservation(ts, supplied, native)
	env, err := r.envelope(source, flowMetadata, ts, scope, source.Partial || scope == events.CaptureScopeFiltered, packet)
	if err != nil {
		return time.Time{}, err
	}
	r.addOwnedCounter(&r.stats.Observed, 1)
	truncated := raw.CaptureLength < raw.OriginalLength || packet.Metadata().Truncated
	eligible := r.cfg.Policy.Inventory.Enabled && r.inventoryTimeEligible(source, ts) && !truncated && packetEvidenceMatches(packet, env.Flow)
	udpEvidence := r.observeNetworkDatagram(source, env, packet, truncated)
	if !r.transportOnlyProfile() {
		observation, radiusErr := grpcadapter.RADIUSFromProto(raw)
		if native != nil {
			observation, radiusErr = native.radius, nil
		}
		if radiusErr != nil {
			logger.Debug("Skipping inconsistent RADIUS event provenance", "error", radiusErr)
		} else {
			if observation == nil && radius.MayContainRADIUS(packet) {
				// Generic capture can report RADIUS without creating attribution state.
				decoded, _, decodeErr := radius.DecodePacket(raw.Data, layers.LinkType(raw.LinkType), gopacket.CaptureInfo{Timestamp: ts, CaptureLength: int(raw.CaptureLength), Length: int(raw.OriginalLength)}, radius.CaptureScope{OriginNodeID: source.NodeID, SourceID: source.InterfaceName}, radius.Identity{})
				if decodeErr == nil {
					observation = decoded
				}
			}
			if event, ok := events.RADIUSFromObservation(env, observation); ok {
				r.emit(event)
			}
		}
	}
	connObservation := conntrack.FromPacket(packet, env, inputMetadata.Protocol)
	if fragments != nil {
		var records conntrack.PhysicalRecords
		count, ipBytes, payloadBytes := fragments.Counts()
		if count != 0 {
			records.Count, connObservation.IPBytes, connObservation.PayloadBytes = count, ipBytes, payloadBytes
		} else {
			// Keep the ordinary logical byte totals and mark its coverage partial.
			records.Count = 1
		}
		records.First, records.Last, records.TimeRangeKnown = fragments.TimeRange()
		connObservation.PhysicalRecords = &records
	}
	connObservation.TimestampKnown = true
	connObservation.ClockDomain = r.flowRetentionDomain(source)
	if connObservation.ClockDomain == clockdomain.NativeLiveFlow {
		connObservation.RetentionTime = &r.liveFlowClocks.local
	} else if physicalKnown && r.domain != clockdomain.Live {
		connObservation.RetentionTime = &r.watermark
	}
	connObservation.AnalysisScope = r.associationScope(source, env)
	// Empty scope means source normalization failed, not a default namespace.
	// Preserve stateless metadata while refusing correlation and inventory state.
	if connObservation.AnalysisScope != "" {
		identityScope, err := r.observationIdentityScope(source, env)
		if err != nil {
			return time.Time{}, fmt.Errorf("connection identity scope: %w", err)
		}
		connObservation.IdentityScope, connObservation.IdentityScopeKnown = identityScope, true
		connObservation.InventoryEligible = eligible
		connObservation.UDP = udpEvidence
		connEvents, inventoryProof, err := r.connections.ObserveWithInventory(connObservation)
		if err != nil {
			return time.Time{}, fmt.Errorf("observe connection: %w", err)
		}
		r.emitInventory(source, inventoryProof)
		for _, ev := range connEvents {
			r.emitConnection(ev)
		}
	}
	tcp, isTCP := packet.TransportLayer().(*layers.TCP)
	if r.cfg.TLS != nil && (!isTCP || !r.configuredTLSFlow(tcp.TransportFlow())) ||
		r.cfg.SMTP != nil && (!isTCP || !r.configuredSMTPFlow(tcp.TransportFlow())) {
		return ts, nil
	}
	if isTCP {
		// Connection accounting includes short observations. Dedicated TCP
		// framing only accepts complete physical records, even when a checked
		// recipe exposes an apparently complete analysis view.
		physicalTruncated := truncated || native != nil && native.physicalTruncated
		if physicalTruncated && (r.cfg.TLS != nil || r.cfg.SMTP != nil || r.configuredHTTPFlow(tcp.TransportFlow())) {
			return ts, nil
		}
		// Packet-local analyzers may recognize an incomplete TCP segment. Wait
		// for bounded reassembly so all paths emit the same canonical event at
		// the final-byte timestamp. The result remains useful as a parser hint
		// for protocols detected on non-standard ports.
		metadata := inputMetadata
		if !r.transportOnlyProfile() {
			metadata = proto.Clone(raw.Metadata).(*data.PacketMetadata)
		}
		if protocolHint == "" {
			protocolHint = applicationProtocolHint(raw.Metadata)
		}
		metadata.Tls, metadata.Http, metadata.Email, metadata.Dns = nil, nil, nil, nil
		r.emitMetadata(env, metadata, r.associationScope(source, env))
		r.observeTCP(source, packet, ts, scope, source.Partial || scope == events.CaptureScopeFiltered, protocolHint, !physicalKnown, flowid.Identity{UID: env.UID, CommunityID: env.CommunityID})
	} else {
		// Keep compatibility with metadata-only captured packets.
		metadata := inputMetadata
		if !r.transportOnlyProfile() && r.dnsQueries != nil {
			// Correlation clears untrusted association fields on an owned view,
			// including metadata-only captures with no completed wire proof.
			metadata = proto.Clone(raw.Metadata).(*data.PacketMetadata)
		}
		var completedDNS *completedDNSMessage
		if udp, isUDP := packet.TransportLayer().(*layers.UDP); isUDP {
			if metadata == raw.Metadata {
				metadata = proto.Clone(raw.Metadata).(*data.PacketMetadata)
			}
			hint := protocolHint
			if hint == "" {
				hint = applicationProtocolHint(raw.Metadata)
			}
			metadata.Dns = nil
			if !truncated {
				completedDNS = r.rawDNSMessage(packet, hint)
				if completedDNS != nil {
					defer r.releaseDNSMessage(completedDNS)
					completedDNS.timestampKnown = physicalKnown
					metadata.Dns = completedDNS.metadata
				} else if r.dnsQueries != nil && (hint == "dns" || r.isDNSPort(uint16(udp.SrcPort)) || r.isDNSPort(uint16(udp.DstPort))) {
					r.taintDNSPayload(protocolRetentionDomain(r.domain, source.nativeLive), env, udp.Payload, 0, connObservation.AnalysisScope)
				}
			}
		}
		r.emitNativeMetadata(protocolRetentionDomain(r.domain, source.nativeLive), env, metadata, nil, completedDNS, false, nil, r.associationScope(source, env))
	}
	return ts, nil
}

// capturedTransportMetadata extracts only network endpoints and transport facts
// from the already bounded local view; it performs no application recognition.
func capturedTransportMetadata(packet gopacket.Packet) *data.PacketMetadata {
	metadata := &data.PacketMetadata{}
	if network := packet.NetworkLayer(); network != nil {
		metadata.SrcIp = network.NetworkFlow().Src().String()
		metadata.DstIp = network.NetworkFlow().Dst().String()
	}
	switch transport := packet.TransportLayer().(type) {
	case *layers.TCP:
		metadata.Transport = "tcp"
		metadata.SrcPort = uint32(transport.SrcPort)
		metadata.DstPort = uint32(transport.DstPort)
	case *layers.UDP:
		metadata.Transport = "udp"
		metadata.SrcPort = uint32(transport.SrcPort)
		metadata.DstPort = uint32(transport.DstPort)
	}
	return metadata
}

// flowOnlyMetadata owns only its descriptor. Immutable flow text is borrowed for
// this synchronous observation; application trees, maps and unknown protobuf
// fields are never retained or copied into a transport-only profile.
func flowOnlyMetadata(m *data.PacketMetadata) *data.PacketMetadata {
	return &data.PacketMetadata{Protocol: m.Protocol, SrcIp: m.SrcIp, DstIp: m.DstIp, SrcPort: m.SrcPort, DstPort: m.DstPort, Transport: m.Transport}
}

// transportOnlyDecoder uses the normal link/network/transport decoders, stopping
// immediately after the first transport layer. Wrapping each NextDecoder keeps
// even eager standard-port dispatch from reaching an application decoder.
type transportOnlyDecoder struct{ first gopacket.Decoder }

func (d transportOnlyDecoder) Decode(bytes []byte, p gopacket.PacketBuilder) error {
	b := &transportOnlyBuilder{PacketBuilder: p}
	return d.first.Decode(bytes, b)
}

type transportOnlyBuilder struct {
	gopacket.PacketBuilder
	transport bool
}

func (b *transportOnlyBuilder) SetTransportLayer(layer gopacket.TransportLayer) {
	b.transport = true
	b.PacketBuilder.SetTransportLayer(layer)
}
func (b *transportOnlyBuilder) NextDecoder(next gopacket.Decoder) error {
	if b.transport {
		return nil
	}
	return b.PacketBuilder.NextDecoder(transportOnlyStep{next: next, builder: b})
}

type transportOnlyStep struct {
	next    gopacket.Decoder
	builder *transportOnlyBuilder
}

func (d transportOnlyStep) Decode(bytes []byte, _ gopacket.PacketBuilder) error {
	return d.next.Decode(bytes, d.builder)
}

// capturedNonIPFrame recognizes a decoded link header that selects a protocol
// outside IP flow analysis. A decoder error in that protocol does not make the
// frame an invalid IP flow. Encapsulation headers alone are not enough evidence:
// their payload could be a malformed IP packet or an incomplete VLAN header.
func capturedNonIPFrame(packet gopacket.Packet) bool {
	if packet.NetworkLayer() != nil {
		return false
	}
	var etherType layers.EthernetType
	found := false
	for _, layer := range packet.Layers() {
		switch header := layer.(type) {
		case *layers.IPv4, *layers.IPv6:
			return false
		case *layers.Ethernet:
			etherType, found = header.EthernetType, true
		case *layers.LinuxSLL:
			etherType, found = header.EthernetType, true
		case *layers.LinuxSLL2:
			if header.NextLayerType() == gopacket.LayerTypePayload {
				return true // Unsupported cooked hardware/protocol remains opaque.
			}
			etherType, found = header.EthernetType, true
		case *layers.Dot1Q:
			if len(header.LayerContents()) >= 4 {
				etherType, found = header.Type, true
			}
		case *layers.SNAP:
			etherType, found = header.Type, true
		}
	}
	if !found {
		return false
	}
	switch etherType {
	case layers.EthernetTypeARP, layers.EthernetTypeEAPOL,
		layers.EthernetTypeCiscoDiscovery, layers.EthernetTypeNortelDiscovery,
		layers.EthernetTypeLinkLayerDiscovery, layers.EthernetTypeEthernetCTP,
		layers.EthernetTypePPPoEDiscovery:
		return true
	default:
		// Unregistered EtherTypes have no decoder; this is ordinary traffic
		// outside the event model, not a failed attempt to decode an IP flow.
		return etherType.LayerType() == gopacket.LayerTypeZero
	}
}

// capturedFlowMetadata distinguishes decoded flow protocols from other valid
// capture traffic. ICMP type/code occupy the port fields only in event flow
// tuples; leave the shared packet metadata unchanged for other consumers.
func capturedFlowMetadata(packet gopacket.Packet, metadata *data.PacketMetadata) (*data.PacketMetadata, bool) {
	var transport string
	var icmpType, icmpCode uint8
	if icmp, ok := packet.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4); ok && len(icmp.LayerContents()) >= 8 {
		transport, icmpType, icmpCode = "icmp", icmp.TypeCode.Type(), icmp.TypeCode.Code()
	} else if icmp, ok := packet.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6); ok && len(icmp.LayerContents()) >= 4 {
		transport, icmpType, icmpCode = "icmpv6", icmp.TypeCode.Type(), icmp.TypeCode.Code()
	} else {
		switch packet.TransportLayer().(type) {
		case *layers.TCP, *layers.UDP:
			return metadata, true
		default:
			return metadata, false
		}
	}
	flowMetadata := proto.Clone(metadata).(*data.PacketMetadata)
	if flowMetadata.Transport == "" {
		flowMetadata.Transport = transport
	}
	flowMetadata.SrcPort, flowMetadata.DstPort = uint32(icmpType), uint32(icmpCode)
	return flowMetadata, true
}

func applicationProtocolHint(meta *data.PacketMetadata) string {
	if meta == nil {
		return ""
	}
	switch {
	case meta.Dns != nil:
		return "dns"
	case meta.Http != nil:
		return "http"
	case meta.Tls != nil:
		return "tls"
	case meta.Email != nil:
		if strings.EqualFold(meta.Protocol, "imap") || strings.EqualFold(meta.Protocol, "pop3") {
			return ""
		}
		return "smtp"
	}
	switch strings.ToLower(meta.Protocol) {
	case "http", "tls", "smtp", "dns", "ssh":
		return strings.ToLower(meta.Protocol)
	default:
		return ""
	}
}

func (r *Runtime) expireAfterBatch(newest time.Time) {
	if !r.nextExpiryKnown || !newest.Before(r.nextExpiry) {
		r.expire(newest)
		r.nextExpiry = newest.Add(r.cfg.ExpiryInterval)
		r.nextExpiryKnown = true
	}
}

// baseEnvelope preserves physical event facts without consulting identity owners.
func baseEnvelope(source Source, meta *data.PacketMetadata, ts time.Time, scope events.CaptureScope, partial bool) (events.Envelope, error) {
	flow, err := FlowTuple(meta)
	if err != nil {
		return events.Envelope{}, err
	}
	if _, err := flowid.Normalize(flow); err != nil {
		return events.Envelope{}, err
	}
	nodeID := source.NodeID
	if nodeID == "" {
		nodeID = source.CaptureSource
	}
	return events.Envelope{Timestamp: ts, NodeID: nodeID, Flow: flow, CaptureScope: scope, Partial: partial, Provenance: events.SourceProvenance{ObservationScope: source.ObservationScope, CaptureSource: source.CaptureSource, InterfaceName: source.InterfaceName, InterfaceIndex: source.InterfaceIndex, InputFile: source.InputFile, ProcessorNodeIDs: append([]string(nil), source.ProcessorNodeIDs...)}}, nil
}

func identityScopeForNamespace(namespace string) flowid.Scope {
	return flowid.Scope(sha256.Sum256([]byte("event-analysis-uid-scope-v1\x00" + namespace)))
}

func (r *Runtime) observationIdentityScope(source Source, env events.Envelope) (flowid.Scope, error) {
	namespace, err := r.cachedSourceNamespace(effectiveAssociationSource(source, env))
	if err != nil {
		return flowid.Scope{}, err
	}
	if r.separateLiveRetention() && env.Flow.Protocol == flowid.ProtocolTCP {
		namespace = r.tcpNamespace(source, namespace)
	}
	return identityScopeForNamespace(namespace), nil
}

func (r *Runtime) envelope(source Source, meta *data.PacketMetadata, ts time.Time, scope events.CaptureScope, partial bool, packets ...gopacket.Packet) (events.Envelope, error) {
	return r.envelopeForObservation(source, meta, ts, scope, partial, false, packets...)
}

func (r *Runtime) envelopeForObservation(source Source, meta *data.PacketMetadata, ts time.Time, scope events.CaptureScope, partial, unordered bool, packets ...gopacket.Packet) (events.Envelope, error) {
	env, err := baseEnvelope(source, meta, ts, scope, partial)
	if err != nil {
		return events.Envelope{}, err
	}
	identityScope, namespaceErr := r.observationIdentityScope(source, env)
	if namespaceErr != nil {
		// Unrepresentable source facts may still produce stateless observations,
		// but cannot borrow identity from either cache or retained owners.
		env.CommunityID, err = flowid.CommunityID(env.Flow, r.cfg.Flow.Seed)
		return env, err
	}
	domain := r.flowRetentionDomain(source)
	identity, held, err := r.connections.LookupIdentity(env.Flow, domain, identityScope)
	if err != nil {
		return env, err
	}
	if !held {
		var packet gopacket.Packet
		if len(packets) > 0 {
			packet = packets[0]
		}
		// The native parser retains its original Source projection. In
		// particular, an absent analysis node stays absent in its namespace even
		// when the public event node falls back to CaptureSource.
		nativeNamespace, err := r.cachedSourceNamespace(source)
		if err != nil {
			return env, err
		}
		identity, held = r.nativeFlowIdentity(r.tcpNamespace(source, nativeNamespace), env.Flow, packet, ts)
	}
	if held {
		env.UID, env.CommunityID = identity.UID, identity.CommunityID
		return env, nil
	}
	retentionTime := ts
	if r.watermarkKnown && r.watermark.After(retentionTime) {
		retentionTime = r.watermark
	}
	if r.expiryWatermarkKnown && r.expiryWatermark.After(retentionTime) {
		retentionTime = r.expiryWatermark
	}
	switch domain {
	case clockdomain.NativeLiveFlow:
		retentionTime = r.liveFlowClocks.local
	case clockdomain.RemoteLiveFlow:
		retentionTime = r.liveFlowClocks.remoteExpiry
	}
	if unordered {
		return r.identity.EnrichUnorderedDomainScoped(env, retentionTime, domain, identityScope)
	}
	return r.identity.EnrichObservedDomainScoped(env, retentionTime, domain, identityScope)
}

// envelopeWithIdentity uses the native generation's immutable identity even
// after its map entry has retired. Completion never re-enters the reuse cache or
// the native assembler while that assembler is delivering its callbacks.
func (r *Runtime) envelopeWithIdentity(source Source, meta *data.PacketMetadata, ts time.Time, scope events.CaptureScope, partial bool, identity flowid.Identity) (events.Envelope, error) {
	env, err := baseEnvelope(source, meta, ts, scope, partial)
	if err != nil {
		return events.Envelope{}, err
	}
	if _, err := r.observationIdentityScope(source, env); err != nil {
		return env, fmt.Errorf("native identity scope: %w", err)
	}
	if identity.UID == "" || identity.CommunityID == "" {
		return env, fmt.Errorf("native generation has no flow identity")
	}
	env.UID, env.CommunityID = identity.UID, identity.CommunityID
	return env, nil
}

func (r *Runtime) emit(ev events.Event) {
	r.addOwnedCounter(&r.stats.Emitted, 1)
	if r.cfg.LosslessDelivery {
		if !r.cfg.Dispatcher.EnqueueLossless(context.Background(), ev) {
			r.addOwnedCounter(&r.stats.Dropped, 1)
		}
		return
	}
	if !r.cfg.Dispatcher.Enqueue(ev) {
		r.addOwnedCounter(&r.stats.Dropped, 1)
	}
}

func (r *Runtime) emitMetadata(env events.Envelope, meta *data.PacketMetadata, scope ...string) {
	r.emitMetadataWithCompletedHTTP(env, meta, nil, scope...)
}
func (r *Runtime) emitMetadataWithCompletedHTTP(env events.Envelope, meta *data.PacketMetadata, completed *types.HTTPMetadata, scope ...string) {
	r.emitCompletedMetadata(env, meta, completed, nil, false, scope...)
}
func (r *Runtime) emitCompletedMetadata(env events.Envelope, meta *data.PacketMetadata, completed *types.HTTPMetadata, completedDNS *completedDNSMessage, nativeTLS bool, scope ...string) {
	r.emitNativeMetadata(r.domain, env, meta, completed, completedDNS, nativeTLS, nil, scope...)
}

func (r *Runtime) emitNativeMetadata(dnsDomain clockdomain.Domain, env events.Envelope, meta *data.PacketMetadata, completed *types.HTTPMetadata, completedDNS *completedDNSMessage, nativeTLS bool, completedSMTP *types.EmailMetadata, scope ...string) {
	if r.cfg.SMTP != nil && !r.selectCompletedSMTP(env, completedSMTP) {
		return
	}
	if r.cfg.TLS != nil {
		if meta.Tls != nil && r.selectCompletedTLS(env, meta.Tls, nativeTLS) {
			r.emitTLSMetadata(env, meta.Tls)
		}
		return
	}
	if meta.Dns != nil {
		r.observeDNSCorrelation(dnsDomain, env, meta.Dns, completedDNS, scope)
	}
	if meta.Dns != nil && r.selectCompletedDNS(env, completedDNS) {
		r.emit(MapDNS(env, meta.Dns))
		r.observeDNSNotice(dnsDomain, env, meta.Dns, scope)
	}
	// A dedicated DNS profile cannot acquire output rights from transported or
	// guessed metadata for another application. Connection/inventory observation
	// is independent and already occurs before this application boundary.
	if r.cfg.DNS != nil {
		return
	}
	if meta.Email != nil {
		e := events.NewSMTPEvent(env)
		e.MailFrom = meta.Email.MailFrom
		if len(meta.Email.RcptTo) > 0 {
			e.Recipients = make([]string, len(meta.Email.RcptTo))
			copy(e.Recipients, meta.Email.RcptTo)
		}
		e.Subject = meta.Email.Subject
		e.MessageID = meta.Email.MessageId
		r.emit(e)
		r.emitSMTPFiles(env, meta.Email)
	}
	if r.cfg.SMTP != nil {
		return
	}
	if meta.Tls != nil {
		r.emitTLSMetadata(env, meta.Tls)
	}
	if meta.Http != nil && r.selectCompletedHTTP(env, completed) {
		r.emit(MapHTTP(env, meta.Http, r.cfg.IncludeHTTPHeaders))
		r.emitHTTPFile(env, meta.Http)
	}
}

func (r *Runtime) emitTLSMetadata(env events.Envelope, metadata *data.TLSMetadata) {
	tls := MapTLS(env, metadata)
	r.addOwnedCounter(&r.stats.TLSClientHelloCount, tls.ClientHelloCount)
	r.addOwnedCounter(&r.stats.TLSECHOfferedCount, tls.ECHOfferedCount)
	r.emit(tls)
}

func (r *Runtime) emitSMTPFiles(env events.Envelope, meta *data.EmailMetadata) {
	const multipartPrefix = "multipart/"
	if !r.cfg.IncludeEmailBodyPreview || len(meta.BodyPreview) == 0 || len(meta.ContentType) < len(multipartPrefix) || !strings.EqualFold(meta.ContentType[:len(multipartPrefix)], multipartPrefix) {
		return
	}
	err := fileanalysis.VisitSMTPAttachments(meta.BodyPreview, meta.ContentType, r.cfg.Files.MaxFileSize, r.reassemblyRetention, func(item fileanalysis.Observation) error {
		item.Envelope, item.TotalBytes, item.Truncated = env, uint64(len(item.Content)), item.Truncated || meta.BodyTruncated
		err := r.files.VisitSMTPAnalysis(item, r.reassemblyRetention, func(ev events.FileMetadataEvent, content *events.FileContentEvent) error {
			r.emit(ev)
			if content != nil {
				r.emit(*content)
			}
			return nil
		})
		if errors.Is(err, fileanalysis.ErrSMTPAttachmentRetention) {
			return err
		}
		if err != nil {
			r.addOwnedCounter(&r.stats.Invalid, 1)
		}
		return nil
	})
	// Resource refusal is reported by the shared ledger, not malformed traffic
	// or packet-loss counters. A valid SMTP event already emitted remains valid.
	if err != nil && !errors.Is(err, fileanalysis.ErrSMTPAttachmentRetention) {
		r.addOwnedCounter(&r.stats.Invalid, 1)
	}
}

func (r *Runtime) emitHTTPFile(env events.Envelope, meta *data.HTTPMetadata) {
	if len(meta.BodyPreview) == 0 || !(meta.IsServer || strings.EqualFold(meta.Type, "response")) {
		return
	}
	ReverseFlow(&env.Flow)
	filename := ""
	if d := meta.Headers["content-disposition"]; d != "" {
		if _, p, e := mime.ParseMediaType(d); e == nil {
			filename = p["filename"]
		}
	}
	ev, content, err := r.files.Analyze(fileanalysis.Observation{Envelope: env, Source: "HTTP", Filename: filename, ContentType: meta.ContentType, ContentEncoding: meta.Headers["content-encoding"], Content: meta.BodyPreview, TotalBytes: meta.BodySize, Truncated: meta.BodyTruncated})
	if err != nil {
		r.addOwnedCounter(&r.stats.Invalid, 1)
		return
	}
	r.emit(ev)
	if content != nil {
		r.emit(*content)
	}
}

// Capture progress governs evidence ordering; timer progress only governs
// expiry. Transport delay must not make an ordered packet look out of order.
func (r *Runtime) advanceWatermark(at time.Time) {
	if !r.watermarkKnown || at.After(r.watermark) {
		r.watermark = at
		r.watermarkKnown = true
		if r.cfg.LiveExpiry && r.domain == clockdomain.Live {
			r.captureReceived = r.liveExpiryNow()
			r.captureReceivedKnown = true
		}
	}
	if !r.expiryWatermarkKnown || at.After(r.expiryWatermark) {
		r.expiryWatermark = at
		r.expiryWatermarkKnown = true
	}
}

func (r *Runtime) resetClocks() {
	r.liveFlowClocks = liveFlowRetention{}
	r.preparedReplayOwner = preparedReplayOwner{}
	r.preparedReplayFinished = false
	r.nativeReplaySeen = false
	r.clocks = make(map[clockdomain.Domain]runtimeClock)
	r.domainGeneration = make(map[clockdomain.Domain]uint64)
	r.runtimeClock = runtimeClock{}
}

func (r *Runtime) resetSelectedClock() {
	if r.domain == clockdomain.Live {
		r.liveFlowClocks = liveFlowRetention{}
	}
	r.watermarkKnown, r.expiryWatermarkKnown, r.nextExpiryKnown, r.dnsCaptureKnown = false, false, false, false
	r.captureReceivedKnown, r.dnsCaptureReceivedKnown = false, false
	r.watermark = time.Time{}
	r.expiryWatermark = time.Time{}
	r.captureReceived = time.Time{}
	r.dnsCaptureWatermark, r.dnsCaptureReceived = time.Time{}, time.Time{}
}

func (r *Runtime) expireIdle(now time.Time) {
	r.expireIdleWithClock(func() time.Time { return now })
}

func (r *Runtime) expireIdleWithClock(sample func() time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return
	}
	now := sample()
	restore := r.selectDomain(clockdomain.Live)
	defer restore()
	if r.separateLiveRetention() {
		r.liveFlowClocks.idle(now)
	}
	if r.dnsQueries != nil && r.dnsCaptureReceivedKnown {
		elapsed := now.Sub(r.dnsCaptureReceived)
		if elapsed < 0 {
			elapsed = 0
		}
		r.dnsQueries.AdvanceDomain(r.domain, r.dnsCaptureWatermark.Add(elapsed))
	}
	if !r.captureReceivedKnown {
		return
	}
	// Use elapsed local time, not the watcher's absolute clock: a remote
	// capture clock can be offset from the watcher clock.
	elapsed := now.Sub(r.captureReceived)
	if elapsed < 0 {
		elapsed = 0
	}
	r.expireState(r.watermark.Add(elapsed), true)
}

// advanceObservation runs only after record validation, before identity,
// connection or protocol lookup. Native supplied progress is a capture fact of
// this validated record, rather than an independent trusted progress request.
func (r *Runtime) advanceObservation(at time.Time, supplied bool, native *nativeObservation) {
	if native != nil && native.progressKnown {
		if native.progress.After(at) {
			at = native.progress
		}
		supplied = true
	}
	if r.separateLiveRetention() {
		r.liveFlowClocks.observe(at, r.liveExpiryNow(), native != nil)
	}
	if supplied && !(r.separateLiveRetention() && native != nil) {
		r.advanceDNSCaptureClock(at)
	}
	r.expire(at)
}

func (r *Runtime) expireTCP() {
	if r.separateLiveRetention() {
		r.expireLiveTCP()
		return
	}
	if r.tcpAssembler != nil && r.expiryWatermarkKnown {
		r.tcpAssembler.FlushCloseAtOrBeforeMatching(r.expiryWatermark.Add(-r.cfg.Connections.IdleTimeout), r.matchesDomain())
	}
}

func (r *Runtime) expire(now time.Time) {
	r.advanceWatermark(now)
	r.expireState(now, false)
}

func (r *Runtime) expireState(now time.Time, idle bool) {
	if !r.expiryWatermarkKnown || now.After(r.expiryWatermark) {
		r.expiryWatermark = now
		r.expiryWatermarkKnown = true
	}
	// The watcher may already have advanced expiry beyond the latest physical
	// packet. Backward observations cannot move any owner behind that frontier.
	now = r.expiryWatermark
	if r.separateLiveRetention() {
		clocks := &r.liveFlowClocks
		if clocks.localKnown {
			r.advanceNetworkRetention(clockdomain.NativeLiveFlow, clocks.local, clocks.local, false)
		}
		if clocks.remoteKnown {
			r.advanceNetworkRetention(clockdomain.Live, clocks.remoteCapture, clocks.remoteExpiry, idle)
		}
	} else {
		r.advanceNetworkRetention(r.domain, r.watermark, now, idle)
	}
	r.expireDNS()
	r.expireTCP()
	frontiers := [3]clockdomain.Frontier{{Domain: r.domain, Now: now}}
	active := frontiers[:1]
	if r.separateLiveRetention() {
		if r.liveFlowClocks.localKnown {
			active = append(active, clockdomain.Frontier{Domain: clockdomain.NativeLiveFlow, Now: r.liveFlowClocks.local})
		}
		if r.liveFlowClocks.remoteKnown {
			active = append(active, clockdomain.Frontier{Domain: clockdomain.RemoteLiveFlow, Now: r.liveFlowClocks.remoteExpiry})
		}
	}
	for _, ev := range r.connections.ExpireDomains(active...) {
		r.emitConnection(ev)
	}
	r.identity.ExpireDomains(active...)
}

func (r *Runtime) Expire(now time.Time) { r.ExpireDomain(now, clockdomain.Live) }

// ExpireDomain advances only the selected local capture clock.
func (r *Runtime) ExpireDomain(now time.Time, domain clockdomain.Domain) {
	if !domain.Valid() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	// Unscoped native progress cannot advance an explicitly owned prepared timeline.
	if domain == clockdomain.Replay && r.admitNativeReplay() != nil {
		return
	}
	restore := r.selectDomain(domain)
	defer restore()
	if !r.closed {
		if r.separateLiveRetention() {
			r.liveFlowClocks.observe(now, r.liveExpiryNow(), true)
		} else {
			r.advanceDNSCaptureClock(now)
		}
		r.expire(now)
	}
}

// EOF finalizes all domains; mixed-source owners must use EOFDomain instead.
func (r *Runtime) EOF() {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return
	}
	for domain := clockdomain.Live; domain < clockdomain.Count; domain++ {
		if domain == clockdomain.Replay && r.preparedReplayOwner != (preparedReplayOwner{}) {
			continue
		}
		restore := r.selectDomain(domain)
		r.eofSelectedDomain(false)
		restore()
	}
	for key := range r.preparedSessions {
		r.finishPreparedSessionLocked(key)
	}
	if r.preparedReplayOwner == (preparedReplayOwner{}) {
		r.httpRequireSYN, r.dnsRequireSYN, r.reassemblyRequireSYN = false, false, false
	}
}
func (r *Runtime) Reset() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.preparedReplayOwner != (preparedReplayOwner{}) || len(r.preparedSessions) != 0 {
		return fmt.Errorf("prepared replay ownership requires runtime close before reset")
	}
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	if r.tcpAssembler != nil {
		r.tcpAssembler.FlushAll()
	}
	for _, ev := range r.connections.Close() {
		r.emitConnection(ev)
	}
	return r.resetState()
}
func (r *Runtime) Close() {
	r.stopLiveExpiry()
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return
	}
	if r.tcpAssembler != nil {
		r.tcpAssembler.FlushAll()
	}
	for _, ev := range r.connections.Close() {
		r.emitConnection(ev)
	}
	for key := range r.preparedSessions {
		r.finishPreparedSessionLocked(key)
	}
	if r.dnsTunneling != nil {
		r.dnsTunneling.Stop()
	}
	r.dhcp.Reset()
	r.ntp.Reset()
	r.inventory.Reset()
	if r.dnsQueries != nil {
		r.dnsQueries.Reset()
	}
	r.resetClocks()
	r.closed = true
}
func (r *Runtime) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	stats := r.stats
	stats.ReassemblyRetention = r.ReassemblyRetentionStats()
	stats.HTTPRetention = r.HTTPRetentionStats()
	stats.DNSRetention = r.DNSRetentionStats()
	stats.DHCP = r.dhcp.Stats()
	stats.NTP = r.ntp.Stats()
	stats.Inventory = r.inventory.Stats()
	if r.dnsQueries != nil {
		stats.DNSQueries = r.dnsQueries.Stats()
	}
	if r.dnsTunneling != nil {
		stats.DNS = r.dnsTunneling.Stats()
	}
	return stats
}

func FlowTuple(meta *data.PacketMetadata) (events.FlowTuple, error) {
	src, e := netip.ParseAddr(meta.SrcIp)
	if e != nil {
		return events.FlowTuple{}, fmt.Errorf("source IP %q: %w", meta.SrcIp, e)
	}
	dst, e := netip.ParseAddr(meta.DstIp)
	if e != nil {
		return events.FlowTuple{}, fmt.Errorf("destination IP %q: %w", meta.DstIp, e)
	}
	var p uint8
	switch strings.ToLower(meta.Transport) {
	case "tcp":
		p = 6
	case "udp":
		p = 17
	case "icmp":
		p = 1
	case "icmpv6", "icmp6":
		p = 58
	default:
		return events.FlowTuple{}, fmt.Errorf("unsupported transport %q", meta.Transport)
	}
	return events.FlowTuple{Protocol: p, SourceAddress: src, DestinationAddress: dst, SourcePort: uint16(meta.SrcPort), DestinationPort: uint16(meta.DstPort)}, nil
}
