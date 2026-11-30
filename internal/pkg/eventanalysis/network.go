package eventanalysis

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"

	"github.com/endorses/lippycat/internal/pkg/conntrack"
	"github.com/endorses/lippycat/internal/pkg/dhcp"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/ntp"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Association keys share the native stream's source projection: explicitly
// equivalent mirror domains share physical interfaces, while producer/session,
// capture epochs, file identities and ordered encapsulation remain separate.
// The public event provenance stays unchanged; only the internal scope is hashed.
type associationScopeKey struct {
	node, analysisEpoch string
	generation          uint64
	domainGeneration    uint64
	source              reassemblySourceKey
}

func effectiveAssociationSource(source Source, env events.Envelope) Source {
	p := env.Provenance
	if source.NodeID == "" {
		source.NodeID = env.NodeID
	}
	if source.CaptureSource == "" {
		source.CaptureSource = p.CaptureSource
	}
	if source.InterfaceName == "" {
		source.InterfaceName = p.InterfaceName
	}
	if source.InterfaceIndex == 0 {
		source.InterfaceIndex = p.InterfaceIndex
	}
	if source.InputFile == "" {
		source.InputFile = p.InputFile
	}
	if !source.ObservationScope.Available() {
		source.ObservationScope = p.ObservationScope
	}
	return source
}

// associationScope is direction-independent because DHCP exchanges may change
// their broadcast/unicast flow. Invalid source facts cannot share a fallback
// association namespace. Callers suppress stateful inheritance for empty scope.
func (r *Runtime) associationScope(source Source, env events.Envelope) string {
	normalized, err := sourceReassemblyKey(effectiveAssociationSource(source, env))
	if err != nil {
		// Native stream admission and DNS notice admission report invalid source
		// facts at their boundaries. Avoid counting the same TCP packet twice.
		r.associationValid = false
		r.associationValue = ""
		r.associationDigest = [32]byte{}
		return ""
	}
	key := associationScopeKey{node: env.NodeID, analysisEpoch: r.cfg.AnalysisEpoch, generation: r.generation, domainGeneration: r.domainGeneration[r.domain], source: normalized}
	if !r.associationValid || key != r.associationKey {
		encoded := []byte("event-analysis-association-v2\x00")
		for _, value := range []string{key.node, key.analysisEpoch, encodeSourceNamespace(key.source)} {
			encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(value)))
			encoded = append(encoded, value...)
		}
		encoded = binary.BigEndian.AppendUint64(encoded, key.generation)
		encoded = binary.BigEndian.AppendUint64(encoded, key.domainGeneration)
		privateDigest := sha256.Sum256(encoded)
		r.associationValue = "event-association-v2:" + hex.EncodeToString(privateDigest[:])
		r.associationDigest = sha256.Sum256([]byte(r.associationValue))
		r.associationKey = key
		r.associationValid = true
	}
	return r.associationValue
}

func (r *Runtime) observeNetworkDatagram(source Source, env events.Envelope, packet gopacket.Packet, captureTruncated bool) *conntrack.UDPEvidence {
	if r.cfg.TLS != nil {
		// A dedicated TCP hello profile supplies no datagram application
		// authority, including when supplied on a conventional DHCP/NTP port.
		return nil
	}
	udp, ok := packet.TransportLayer().(*layers.UDP)
	if !ok {
		return nil
	}
	if r.cfg.DNS != nil {
		// Dedicated DNS ports take precedence over other protocol conventions.
		// Inventory may observe validated DNS independently of output selection;
		// DHCP/NTP output must not bypass the completed DNS selection gate.
		return r.dnsInventoryEvidence(udp, env, captureTruncated)
	}
	// A transport port only selects a parser; it is never protocol evidence.
	domain := protocolRetentionDomain(r.domain, source.nativeLive)
	retainedAt := env.Timestamp
	if source.nativeLive {
		retainedAt = r.liveFlowClocks.local
	}
	if udp.SrcPort == 67 || udp.SrcPort == 68 || udp.DstPort == 67 || udp.DstPort == 68 {
		message, err := dhcp.Decode(udp.Payload)
		if message == nil || message.MessageType == 0 {
			return nil
		}
		if err != nil {
			r.addOwnedCounter(&r.stats.Invalid, 1)
		}
		message.Partial = message.Partial || captureTruncated
		message.Truncated = message.Truncated || captureTruncated
		association := r.dhcp.ObserveDomainAt(domain, r.associationScope(source, env), env.Timestamp, retainedAt, message)
		env.Partial = env.Partial || message.Partial
		ev := events.NewDHCPEvent(env)
		ev.Operation, ev.MessageType, ev.HardwareType = message.Operation, message.MessageType, message.HardwareType
		ev.TransactionID = message.TransactionID
		ev.HardwareAddress, ev.ClientIdentifier, ev.ParameterRequestList = message.HardwareAddress, message.ClientIdentifier, message.ParameterRequestList
		ev.ClientAddress, ev.OfferedAddress, ev.NextServerAddress, ev.RelayAddress = message.ClientAddress, message.OfferedAddress, message.NextServerAddress, message.RelayAddress
		ev.ServerIdentifier, ev.RequestedAddress = message.ServerIdentifier, message.RequestedAddress
		ev.Hostname, ev.Domain, ev.LeaseSeconds = message.Hostname, message.Domain, message.LeaseSeconds
		ev.Routers, ev.DNSServers = message.Routers, message.DNSServers
		ev.Association, ev.AssociationID, ev.Truncated = events.AssociationStatus(association.Status), association.ID, message.Truncated
		r.emit(ev.Clone())
		if !r.cfg.Policy.Inventory.Enabled || message.Partial || message.Truncated || (message.RelayAddress.IsValid() && !message.RelayAddress.IsUnspecified()) || !r.unicastEndpoints(env.Flow) {
			return nil
		}
		role := conntrack.UDPRequest
		if message.Role() == dhcp.RoleResponse {
			role = conntrack.UDPResponse
		}
		if association.Status != dhcp.AssociationRequest && association.Status != dhcp.AssociationUnique {
			return nil
		}
		return &conntrack.UDPEvidence{Protocol: "dhcp", Role: role, Key: sha256.Sum256([]byte(association.ID)), Matched: association.Status == dhcp.AssociationUnique}
	}
	if udp.SrcPort != 123 && udp.DstPort != 123 {
		return r.dnsInventoryEvidence(udp, env, captureTruncated)
	}
	observation, err := ntp.Decode(udp.Payload, env.Timestamp)
	if err != nil {
		return nil
	}
	observation.Partial = observation.Partial || captureTruncated
	observation.Truncated = observation.Truncated || captureTruncated
	association := r.ntp.ObserveDomainAt(domain, r.associationScope(source, env), netip.AddrPortFrom(env.Flow.SourceAddress, env.Flow.SourcePort), netip.AddrPortFrom(env.Flow.DestinationAddress, env.Flow.DestinationPort), env.Timestamp, retainedAt, &observation)
	env.Partial = env.Partial || observation.Partial
	ev := events.NewNTPEvent(env)
	ev.Version, ev.Mode, ev.LeapIndicator, ev.Stratum = observation.Version, observation.Mode, observation.LeapIndicator, observation.Stratum
	ev.Poll, ev.Precision, ev.RootDelay, ev.RootDispersion = observation.Poll, observation.Precision, observation.RootDelay, observation.RootDispersion
	ev.ReferenceID = observation.ReferenceID
	ev.Reference, ev.Origin, ev.Receive, ev.Transmit = ntpTimestamp(observation.Reference), ntpTimestamp(observation.Origin), ntpTimestamp(observation.Receive), ntpTimestamp(observation.Transmit)
	ev.Association, ev.AssociationID, ev.Truncated = events.AssociationStatus(association.Status), association.ID, observation.Truncated
	r.emit(ev)
	if !r.cfg.Policy.Inventory.Enabled || observation.Partial || observation.Truncated || !r.unicastEndpoints(env.Flow) || (association.Status != ntp.AssociationRequest && association.Status != ntp.AssociationUnique) {
		return nil
	}
	role := conntrack.UDPRequest
	if observation.Mode == 4 {
		role = conntrack.UDPResponse
	}
	return &conntrack.UDPEvidence{Protocol: "ntp", Role: role, Key: sha256.Sum256([]byte(association.ID)), Matched: association.Status == ntp.AssociationUnique}
}
func ntpTimestamp(t ntp.Timestamp) events.NTPTimestamp {
	return events.NTPTimestamp{Raw: t.Raw, Time: t.Time}
}

// An idle timer can expire requests without changing the last observed packet
// time. A delayed transported packet must still be checked against both.
func (r *Runtime) advanceNetworkRetention(domain clockdomain.Domain, observed, expiresAt time.Time, idle bool) {
	if !idle {
		r.dhcp.AdvanceDomain(domain, observed)
		r.ntp.AdvanceDomain(domain, observed)
		r.inventory.AdvanceDomain(domain, observed)
	}
	if idle || expiresAt.After(observed) {
		r.dhcp.ExpireIdleDomain(domain, expiresAt)
		r.ntp.ExpireIdleDomain(domain, expiresAt)
		r.inventory.ExpireIdleDomain(domain, expiresAt)
	}
}
