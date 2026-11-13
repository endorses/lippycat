//go:build processor || tap || all

package processor

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func radiusFileBatch(t *testing.T, index int, at time.Time, high *time.Time, missing bool, view, epoch, owner string) (*source.PacketBatch, []*data.CapturedPacket) {
	t.Helper()
	packet := radiusOutputFixtures(t)[index]
	require.Equal(t, uint32(layers.LinkTypeEthernet), packet.LinkType)
	effective := append([]byte(nil), packet.Data...)
	link := layers.LinkTypeEthernet
	if view == "NULL" {
		effective = append([]byte{2, 0, 0, 0}, effective[14:]...)
		packet.Data = effective
		packet.LinkType = uint32(layers.LinkTypeNull)
		link = layers.LinkTypeNull
	}
	physical := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(packet.Data), Length: len(packet.Data), InterfaceIndex: 1}
	analysis := physical
	if view == "recipe" {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2")}
		udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 7}, gopacket.Payload(effective)))
		packet.Data = buffer.Bytes()
		physical.CaptureLength, physical.Length = len(packet.Data), len(packet.Data)
		packet.PacketViewRecipe = &data.PacketViewRecipe{Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_VXLAN_EXTRACT}}}
	}
	if missing {
		physical.Timestamp = time.Time{}
	}
	packet.TimestampNs = packetwire.OfflineLegacyTimestamp(physical.Timestamp)
	packet.CaptureLength, packet.OriginalLength = uint32(physical.CaptureLength), uint32(physical.Length)
	packet.InterfaceName = "mirror"
	value := packetwire.OfflineProvenance{CaptureEpoch: epoch, Representation: packetwire.OfflineOriginal, Packet: offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 1, LinkType: packet.LinkType, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9, TimestampMissing: missing}, SourcePath: "radius.pcapng.gz", SourceIndex: 1, PhysicalOrdinal: uint64(index + 1), LogicalSequence: uint64(index), OriginalCapture: physical, EffectiveCapture: analysis, OriginalLinkType: layers.LinkType(packet.LinkType), EffectiveLinkType: link, Derived: view == "recipe"}}
	if high != nil {
		value.ObservationTime, value.ObservationTimeKnown = *high, true
	}
	var err error
	packet.OfflineProvenance, err = packetwire.OfflineProvenanceToProto(value)
	require.NoError(t, err)
	batch, err := source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: "edge", ProducerSessionId: "transport-session", CaptureEpoch: "transport-epoch", Sequence: uint64(index + 1), Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	batch.DetectionOwner = owner
	return batch, []*data.CapturedPacket{packet}
}

func newRadiusFileProcessor(t *testing.T) *Processor {
	t.Helper()
	p, err := newTestProcessor(t, Config{ProcessorID: "radius-file", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	return p
}

func TestRADIUSFileExactRequestsResponsesAndEffectiveViews(t *testing.T) {
	for _, view := range []string{"plain", "NULL", "recipe"} {
		for _, tc := range []struct {
			name string
			at   time.Time
			wire bool
		}{
			{"ordinary", time.Unix(100, 123), true}, {"wide", time.Unix(1<<40, 123), false}, {"Go zero", time.Time{}, false}, {"Unix epoch", time.Unix(0, 0), false},
		} {
			t.Run(view+"/"+tc.name, func(t *testing.T) {
				p := newRadiusFileProcessor(t)
				request, packets := radiusFileBatch(t, 0, tc.at, &tc.at, false, view, "file-epoch", "reader")
				before := proto.Clone(packets[0])
				require.NoError(t, p.normalizeRADIUSBatch(request, packets))
				observation := request.Envelopes[0].RADIUS
				require.NotNil(t, observation)
				require.Equal(t, radius.AssociationRequest, observation.Association.Status)
				require.True(t, tc.at.Equal(observation.Capture.Timestamp))
				require.True(t, tc.at.Equal(observation.Association.RequestFirstSeen))
				require.Equal(t, "RADIUS", packets[0].Metadata.Protocol)
				require.Equal(t, tc.wire, packets[0].Radius != nil)
				require.Equal(t, tc.wire, request.Envelopes[0].RADIUSValidationError == nil)
				require.Empty(t, observation.Direct)
				require.Empty(t, observation.Inherited)
				after := proto.Clone(packets[0]).(*data.CapturedPacket)
				after.Metadata = before.(*data.CapturedPacket).Metadata
				after.Radius = nil
				require.True(t, proto.Equal(before, after), "observational normalization preserves immutable physical data/provenance")
				replyAt := tc.at.Add(time.Second)
				reply, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, view, "file-epoch", "reader")
				require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
				response := reply.Envelopes[0].RADIUS
				require.NotNil(t, response)
				require.Equal(t, radius.AssociationUnique, response.Association.Status)
				require.Equal(t, observation.Association.RequestInstanceID, response.Association.RequestInstanceID)
				require.True(t, tc.at.Equal(response.Association.RequestFirstSeen))
				require.True(t, replyAt.Equal(response.Capture.Timestamp))
				require.Equal(t, tc.wire, replies[0].Radius != nil)
				require.False(t, request.MediaSourceTrusted)
				require.False(t, request.RADIUSSourceTrusted)
				require.True(t, request.HistoricalReplay)
			})
		}
	}
}

func TestRADIUSFileMissingPhysicalCannotSeedOrFabricateClaim(t *testing.T) {
	p := newRadiusFileProcessor(t)
	at := time.Unix(100, 0)
	batch, packets := radiusFileBatch(t, 0, at, &at, true, "plain", "file-epoch", "reader")
	packets[0].Radius = &data.RADIUSObservation{Version: 99}
	packets[0].MatchedFilterIds = []string{"untrusted"}
	packets[0].DirectMatchedFilterIds = []string{"direct"}
	packets[0].InheritedMatchedFilterIds = []string{"inherited"}
	require.NoError(t, p.normalizeRADIUSBatch(batch, packets))
	observation := batch.Envelopes[0].RADIUS
	require.NotNil(t, observation)
	require.Equal(t, radius.AssociationMissing, observation.Association.Status)
	require.Nil(t, packets[0].Radius)
	require.Error(t, batch.Envelopes[0].RADIUSValidationError)
	require.Empty(t, observation.Direct)
	require.Empty(t, observation.Inherited)
	require.Empty(t, packets[0].MatchedFilterIds)
	require.Empty(t, packets[0].DirectMatchedFilterIds)
	require.Empty(t, packets[0].InheritedMatchedFilterIds)
	require.Nil(t, packets[0].OfflineProvenance.OriginalCapture.Timestamp)
	replyAt := at.Add(time.Second)
	reply, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, "plain", "file-epoch", "reader")
	require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
	require.NotEqual(t, radius.AssociationUnique, reply.Envelopes[0].RADIUS.Association.Status)
}

func TestRADIUSFileHighwaterExpiresBeforeUnrelatedPacketAndRejectsBackward(t *testing.T) {
	for _, backward := range []bool{false, true} {
		t.Run(map[bool]string{false: "excluded progress", true: "backward candidate"}[backward], func(t *testing.T) {
			p := newRadiusFileProcessor(t)
			at := time.Unix(100, 0)
			request, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "file-epoch", "reader")
			require.NoError(t, p.normalizeRADIUSBatch(request, packets))
			high := at.Add(31 * time.Second)
			progress, records := radiusFileBatch(t, 0, at.Add(-time.Second), &high, false, "plain", "file-epoch", "reader")
			if !backward {
				// UDP packet remains structurally valid but no longer uses a RADIUS port.
				raw := append([]byte(nil), records[0].Data...)
				raw[36], raw[37] = 0x27, 0x0f
				records[0].Data = raw
				var err error
				progress, err = source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: "edge", ProducerSessionId: "transport-session", CaptureEpoch: "transport-epoch", Sequence: 3, Packets: records})
				require.NoError(t, err)
				progress.DetectionOwner = "reader"
			}
			require.NoError(t, p.normalizeRADIUSBatch(progress, records))
			if backward {
				require.Equal(t, radius.AssociationMissing, progress.Envelopes[0].RADIUS.Association.Status)
			} else {
				require.Nil(t, progress.Envelopes[0].RADIUS)
			}
			replyAt := high.Add(time.Second)
			reply, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, "plain", "file-epoch", "reader")
			require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
			require.NotEqual(t, radius.AssociationUnique, reply.Envelopes[0].RADIUS.Association.Status)
		})
	}
}

func TestRADIUSFileScopeAndLiveIsolationWithReplayRetirement(t *testing.T) {
	p := newRadiusFileProcessor(t)
	at := time.Unix(100, 0)
	request, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "epoch-one", "reader-one")
	require.NoError(t, p.normalizeRADIUSBatch(request, packets))
	live := radiusOutputFixtures(t)
	liveAt := time.Unix(1700000000, 0)
	live[0].TimestampNs = liveAt.UnixNano()
	p.normalizeRADIUS("edge", live[:1])
	require.Equal(t, "request", live[0].Radius.AssociationStatus)
	replyAt := at.Add(time.Second)
	for _, scope := range []struct{ epoch, owner string }{{"epoch-two", "reader-one"}, {"epoch-one", "reader-two"}} {
		reply, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, "plain", scope.epoch, scope.owner)
		require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
		require.Equal(t, radius.AssociationMissing, reply.Envelopes[0].RADIUS.Association.Status)
	}
	reply, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, "plain", "epoch-one", "reader-one")
	require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
	require.Equal(t, radius.AssociationUnique, reply.Envelopes[0].RADIUS.Association.Status)
	require.NoError(t, p.radiusCapture.ResetDomain(clockdomain.Replay))
	live[1].TimestampNs = liveAt.Add(time.Second).UnixNano()
	p.normalizeRADIUS("edge", live[1:])
	require.Equal(t, "unique", live[1].Radius.AssociationStatus)
}

func TestRADIUSFileMalformedSuffixRefusesAtomically(t *testing.T) {
	p := newRadiusFileProcessor(t)
	at := time.Unix(100, 0)
	batch, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "file-epoch", "")
	suffix, tail := radiusFileBatch(t, 1, at, &at, false, "plain", "file-epoch", "")
	batch.Envelopes = append(batch.Envelopes, suffix.Envelopes...)
	packets = append(packets, tail...)
	packets[1].OfflineProvenance.Version++
	before := proto.Clone(&data.PacketBatch{Packets: packets})
	sequence := p.enrichmentOwnerSequence.Load()
	require.Error(t, p.normalizeRADIUSBatch(batch, packets))
	require.Nil(t, p.radiusCapture)
	require.Equal(t, sequence, p.enrichmentOwnerSequence.Load())
	require.True(t, proto.Equal(before, &data.PacketBatch{Packets: packets}))
	require.Nil(t, batch.Envelopes[0].RADIUS)
}

func TestRADIUSFileClockOwnersIgnoreSiblingFutureHighwater(t *testing.T) {
	p := newRadiusFileProcessor(t)
	at := time.Unix(100, 0)
	request, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "pass-one", "reader-one")
	require.NoError(t, p.normalizeRADIUSBatch(request, packets))
	future := time.Unix(1<<40, 0)
	sibling, other := radiusFileBatch(t, 0, future, &future, false, "plain", "pass-two", "reader-two")
	require.NoError(t, p.normalizeRADIUSBatch(sibling, other))
	replyAt := at.Add(time.Second)
	reply, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, "plain", "pass-one", "reader-one")
	require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
	require.Equal(t, radius.AssociationUnique, reply.Envelopes[0].RADIUS.Association.Status, "another reader's clock cannot expire this accepted request")
	require.Equal(t, request.Envelopes[0].RADIUS.Association.RequestInstanceID, reply.Envelopes[0].RADIUS.Association.RequestInstanceID)
}

func TestRADIUSFileClockOwnerSurvivesNativeReplayReset(t *testing.T) {
	p := newRadiusFileProcessor(t)
	at := time.Unix(100, 0)
	request, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "file-pass", "reader")
	require.NoError(t, p.normalizeRADIUSBatch(request, packets))
	require.NoError(t, p.radiusCapture.ResetDomain(clockdomain.Replay))
	replyAt := at.Add(time.Second)
	reply, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, "plain", "file-pass", "reader")
	require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
	require.Equal(t, radius.AssociationUnique, reply.Envelopes[0].RADIUS.Association.Status, "native EOF cannot retire another file owner")
	require.Equal(t, request.Envelopes[0].RADIUS.Association.RequestInstanceID, reply.Envelopes[0].RADIUS.Association.RequestInstanceID)
}

func TestRADIUSFileUnavailableProgressDoesNotAgeOwner(t *testing.T) {
	p := newRadiusFileProcessor(t)
	at := time.Unix(100, 0)
	request, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "pass", "reader")
	require.NoError(t, p.normalizeRADIUSBatch(request, packets))
	// A timed observation without supplied progress must not advance retention.
	future := at.Add(100 * time.Hour)
	unrelated, other := radiusFileBatch(t, 0, future, nil, false, "plain", "pass", "reader")
	other[0].Data = append([]byte(nil), other[0].Data...)
	// A distinct identifier avoids changing the original request's association.
	decoded, _, err := packetwire.AnalysisPacketWithOfflineProvenance(other[0])
	require.NoError(t, err)
	udp := decoded.TransportLayer().(*layers.UDP)
	udp.Payload[1]++
	reconstructed, err := source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: unrelated.SourceID, ProducerSessionId: unrelated.ProducerSessionID, CaptureEpoch: unrelated.CaptureEpoch, Packets: other})
	require.NoError(t, err)
	reconstructed.DetectionOwner = "reader"
	require.NoError(t, p.normalizeRADIUSBatch(reconstructed, other))
	require.False(t, reconstructed.Envelopes[0].Source.ObservationTimeKnown)
	replyAt := at.Add(time.Second)
	response, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, "plain", "pass", "reader")
	require.NoError(t, p.normalizeRADIUSBatch(response, replies))
	require.Equal(t, radius.AssociationUnique, response.Envelopes[0].RADIUS.Association.Status)
	require.True(t, reconstructed.Envelopes[0].RADIUS.Capture.Timestamp.Equal(future))
}

func TestRADIUSFileScopeMismatchRefusesBeforeMutation(t *testing.T) {
	for _, field := range []string{"node", "session", "interface", "section", "file interface", "physical length", "logical sequence"} {
		t.Run(field, func(t *testing.T) {
			p := newRadiusFileProcessor(t)
			at := time.Unix(100, 0)
			batch, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "pass", "reader")
			env := batch.Envelopes[0]
			facts := env.Source.ObservationScope.Facts()
			switch field {
			case "node":
				facts.NodeID = "forged"
			case "session":
				facts.ProducerSessionID = "forged"
			case "interface":
				facts.InterfaceName = "forged"
			case "section":
				facts.FileSectionID++
			case "file interface":
				facts.FileInterfaceID++
			case "physical length":
				env.Source.PacketProvenance.OriginalCapture.Length++
			case "logical sequence":
				env.Source.PacketProvenance.LogicalSequence++
			}
			var err error
			env.Source.ObservationScope, err = observationscope.New(facts)
			require.NoError(t, err)
			before := proto.Clone(packets[0])
			require.Error(t, p.normalizeRADIUSBatch(batch, packets))
			require.Nil(t, p.radiusCapture)
			require.True(t, proto.Equal(before, packets[0]))
		})
	}
}

func TestRADIUSFileMergedInputsSharePassProgress(t *testing.T) {
	p := newRadiusFileProcessor(t)
	at := time.Unix(100, 0)
	request, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "pass", "reader")
	require.NoError(t, p.normalizeRADIUSBatch(request, packets))
	future := at.Add(time.Minute)
	sibling, other := radiusFileBatch(t, 0, future, &future, false, "plain", "pass", "reader")
	value, err := packetwire.ValidateOfflinePacketProvenance(other[0])
	require.NoError(t, err)
	value.Packet.SourcePath = "other-file.pcapng"
	value.Packet.SourceIndex++
	value.Packet.Context.SectionID++
	value.Packet.Context.InterfaceID++
	value.Packet.OriginalCapture.InterfaceIndex++
	value.Packet.EffectiveCapture.InterfaceIndex++
	other[0].InterfaceIndex++
	other[0].OfflineProvenance, err = packetwire.OfflineProvenanceToProto(value)
	require.NoError(t, err)
	sibling, err = source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: sibling.SourceID, ProducerSessionId: sibling.ProducerSessionID, CaptureEpoch: sibling.CaptureEpoch, Packets: other})
	require.NoError(t, err)
	sibling.DetectionOwner = "reader"
	require.NoError(t, p.normalizeRADIUSBatch(sibling, other))
	replyAt := at.Add(time.Second)
	response, replies := radiusFileBatch(t, 1, replyAt, &replyAt, false, "plain", "pass", "reader")
	require.NoError(t, p.normalizeRADIUSBatch(response, replies))
	require.NotEqual(t, radius.AssociationUnique, response.Envelopes[0].RADIUS.Association.Status)
}

func TestRADIUSFileUnavailableProgressPreservesObservationChronology(t *testing.T) {
	for _, retransmission := range []bool{false, true} {
		kind := "response"
		if retransmission {
			kind = "retransmission"
		}
		for _, delta := range []time.Duration{-time.Second, 0, time.Second} {
			t.Run(kind+"/"+delta.String(), func(t *testing.T) {
				p := newRadiusFileProcessor(t)
				at := time.Unix(100, 0)
				// A non-RADIUS record establishes only the pass highwater.
				seed, packets := radiusFileBatch(t, 0, at, &at, false, "plain", "pass", "reader")
				packets[0].Data[36], packets[0].Data[37] = 0x27, 0x0f // UDP destination port 9999.
				var err error
				seed, err = source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: seed.SourceID, ProducerSessionId: seed.ProducerSessionID, CaptureEpoch: seed.CaptureEpoch, Packets: packets})
				require.NoError(t, err)
				seed.DetectionOwner = "reader"
				require.NoError(t, p.normalizeRADIUSBatch(seed, packets))
				require.Nil(t, seed.Envelopes[0].RADIUS)
				future := at.Add(10 * time.Second)
				request, requests := radiusFileBatch(t, 0, future, nil, false, "plain", "pass", "reader")
				require.NoError(t, p.normalizeRADIUSBatch(request, requests))
				original := request.Envelopes[0].RADIUS.Association
				require.True(t, original.RequestFirstSeen.Equal(future))
				replyAt := future.Add(delta)
				index := 1
				if retransmission {
					index = 0
				}
				reply, replies := radiusFileBatch(t, index, replyAt, &replyAt, false, "plain", "pass", "reader")
				require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
				observation := reply.Envelopes[0].RADIUS
				require.True(t, observation.Capture.Timestamp.Equal(replyAt))
				if delta < 0 {
					require.Equal(t, radius.AssociationMissing, observation.Association.Status, "a response or retransmission cannot precede its request")
					later := future.Add(2 * time.Second)
					follow, followPackets := radiusFileBatch(t, 1, later, &later, false, "plain", "pass", "reader")
					require.NoError(t, p.normalizeRADIUSBatch(follow, followPackets))
					require.Equal(t, radius.AssociationAmbiguous, follow.Envelopes[0].RADIUS.Association.Status, "chronology conflict taints later same-key correlation")
				} else {
					expected := radius.AssociationUnique
					if retransmission {
						expected = radius.AssociationRequest
					}
					require.Equal(t, expected, observation.Association.Status)
					require.Equal(t, original.RequestInstanceID, observation.Association.RequestInstanceID)
					require.True(t, observation.Association.RequestFirstSeen.Equal(future))
				}
			})
		}
	}
}
