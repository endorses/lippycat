package eventanalysis

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket/layers"
)

// ObserveSelectedNativeTCPDNS emits an authorized completed wire message. The
// native assembler owns DNS framing and query correlation. The contributor
// supplies the directed tuple and never enters packet processing here.
func (r *Runtime) ObserveSelectedNativeTCPDNS(source Source, info capture.PacketInfo, message dns.PacketMessage, retentionAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	if !message.TimestampKnown || message.Generation == 0 || message.Metadata == nil ||
		info.Packet == nil || !message.ObservationScope.Available() || !message.CheckedEncapsulationScope.Available() {
		return fmt.Errorf("selected native TCP DNS requires completed capture facts")
	}
	tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
	if !ok || !r.isDNSPort(uint16(tcp.SrcPort)) && !r.isDNSPort(uint16(tcp.DstPort)) {
		return fmt.Errorf("selected native TCP DNS has no configured transport tuple")
	}
	if err := validateCheckedEncapsulation(message.CheckedEncapsulationScope); err != nil {
		return err
	}
	source.ObservationScope = message.ObservationScope
	source.CheckedEncapsulationScope = message.CheckedEncapsulationScope
	source.InputFile = message.ObservationScope.InputFile()
	source.InterfaceName = message.ObservationScope.InterfaceName()
	source.InterfaceIndex, _ = message.ObservationScope.InterfaceIndex()
	source.CaptureEpoch = message.ObservationScope.CaptureEpoch()
	source.ProducerSessionID = message.ObservationScope.ProducerSessionID()
	if source.CaptureScope == "" {
		source.CaptureScope = events.CaptureScopeFull
	}

	domain := clockdomain.Live
	if capture.ExpiryClockDomain(info) != 0 {
		domain = clockdomain.Replay
		if err := r.admitNativeReplay(); err != nil {
			return err
		}
	}
	restore := r.selectDomain(domain)
	defer restore()
	source.nativeLive = r.separateLiveRetention()
	if source.nativeLive {
		// Native completions may have no admitted originals to initialize the
		// elapsed clock. Start idle expiry even when the packet sink rejects them.
		r.liveFlowClocks.observe(message.CaptureInfo.Timestamp, retentionAt, true)
	}
	env, err := r.envelope(source, capturedTransportMetadata(info.Packet), message.CaptureInfo.Timestamp,
		source.CaptureScope, source.Partial, info.Packet)
	if err != nil {
		return err
	}
	scope := r.associationScope(source, env)
	if scope == "" {
		return fmt.Errorf("selected native TCP DNS lacks an association scope")
	}
	metadata := grpcadapter.DNSMetadataToProto(message.Metadata)
	if r.dnsQueries == nil {
		metadata.CorrelatedQuery = false
		metadata.QueryResponseTimeMs = 0
	}
	r.emit(MapDNS(env, metadata))
	if domain == clockdomain.Replay {
		if r.dnsTunneling != nil {
			r.dnsTunneling.ExpireDomain(domain, retentionAt)
		}
		// Expire against the replay high-water, then judge staleness and
		// debounce using the actual timestamp of the completing original.
		retentionAt = env.Timestamp
	}
	r.observeDNSNoticeAt(protocolRetentionDomain(domain, source.nativeLive), env, metadata, []string{scope}, retentionAt)
	return nil
}
