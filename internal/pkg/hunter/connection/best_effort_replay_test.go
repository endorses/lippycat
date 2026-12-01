//go:build hunter || all

package connection

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
)

type replayAdmissionPeer struct {
	candidateProcessor
	registrationVersion, readinessVersion uint32
	opened                                chan *data.PacketBatch
}

func (p *replayAdmissionPeer) RegisterHunter(ctx context.Context, req *management.HunterRegistration) (*management.RegistrationResponse, error) {
	reply, err := p.candidateProcessor.RegisterHunter(ctx, req)
	if err != nil {
		return nil, err
	}
	reply.RawLinkTypeBits = packetwire.FullLinkTypeBits
	reply.PacketViewProfile = packetwire.OriginalPacketViewProfile
	reply.OfflineProvenanceVersion = p.registrationVersion
	return reply, nil
}

func (p *replayAdmissionPeer) StreamPackets(stream data.DataService_StreamPacketsServer) error {
	probe, err := stream.Recv()
	if err != nil {
		return err
	}
	p.opened <- probe
	if err := stream.Send(&data.StreamControl{RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: p.readinessVersion, FlowControl: data.FlowControl_FLOW_PAUSE}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return stream.Context().Err()
}

func TestBestEffortReplayConnectFencesPolicyAndForwardingUntilFileIngressReady(t *testing.T) {
	for _, row := range []struct {
		name                    string
		registration, readiness uint32
	}{
		{"registration downgrade", 0, 0},
		{"readiness downgrade", 1, 0},
		{"ready", 1, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			peer := &replayAdmissionPeer{registrationVersion: row.registration, readinessVersion: row.readiness, opened: make(chan *data.PacketBatch, 1)}
			dial := backlogPeerDialer(t, peer)
			cfg := failoverTestConfig("processor:55555")
			cfg.MaxReconnectAttempts = 1
			id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "finite-pass", CaptureEpoch: "transport-epoch"}
			cfg.BestEffortReplayIdentity = func() (packetwire.BestEffortReplayIdentity, error) { return id, nil }
			trace := &packetReadyTrace{}
			m, filters, factory := newPacketReadyManager(t, cfg, trace)
			m.dialClient = dial
			runPacketReadyManager(t, m)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			mode, err := m.WaitAcceptedMode(ctx)
			if row.readiness == 0 {
				require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
				require.Zero(t, filters.calls.Load())
				require.Zero(t, factory.calls.Load())
				require.Empty(t, trace.snapshot())
				require.Zero(t, m.AcceptedForwardingMode())
			} else {
				require.NoError(t, err)
				require.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, mode)
				require.Equal(t, []string{"policy", "filters", "factory", "pending"}, trace.snapshot())
				require.True(t, m.GetForwardingManager().IsPaused(), "initial PAUSE applies before sender admission")
			}
			if row.registration == 0 {
				require.Empty(t, peer.opened)
				return
			}
			select {
			case probe := <-peer.opened:
				got, requested, err := packetwire.ParseBestEffortReplayOpen(probe)
				require.NoError(t, err)
				require.True(t, requested)
				require.Equal(t, id, got)
			case <-ctx.Done():
				t.Fatal("replay registration did not issue its explicit file probe")
			}
		})
	}
}

func TestTCPOriginalsRequireExactRegistrationAndEveryReadiness(t *testing.T) {
	t.Run("v1", func(t *testing.T) {
		checkTCPOriginalsRegistrationAndReadiness(t, packetwire.OfflineTCPOriginalsVersion, packetwire.OfflineTCPFragmentOriginalsVersion)
	})
	t.Run("v2", func(t *testing.T) {
		checkTCPOriginalsRegistrationAndReadiness(t, packetwire.OfflineTCPFragmentOriginalsVersion, packetwire.OfflineTCPOriginalsVersion)
	})
}

func checkTCPOriginalsRegistrationAndReadiness(t *testing.T, version, otherVersion uint32) {
	t.Helper()
	for _, row := range []struct {
		name                            string
		offered                         bool
		selected, readiness             uint32
		binding, mayRegister, mayReplay bool
	}{
		{"unsolicited registration", false, version, 0, true, false, false},
		{"legacy registration", true, 0, 0, true, false, false},
		{"different registration", true, otherVersion, 0, true, false, false},
		{"missing registration binding", true, version, version, false, false, false},
		{"unsolicited readiness", false, 0, version, true, true, false},
		{"legacy readiness", true, version, 0, true, true, false},
		{"different readiness", true, version, otherVersion, true, true, false},
		{"exact", true, version, version, true, true, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			m.connCtx = t.Context()
			m.config.VoIPMode = true
			m.config.PreserveTCPOriginals = row.offered && version == packetwire.OfflineTCPOriginalsVersion
			m.config.PreserveFragmentedTCPOriginals = row.offered && version == packetwire.OfflineTCPFragmentOriginalsVersion
			m.config.TLSEnabled, m.config.TLSCertFile, m.config.TLSKeyFile = true, "cert.pem", "key.pem"
			id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "finite-pass", CaptureEpoch: "transport-epoch"}
			m.config.BestEffortReplayIdentity = func() (packetwire.BestEffortReplayIdentity, error) { return id, nil }
			client.response = &management.RegistrationResponse{Accepted: true, AssignedId: m.config.HunterID, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
				PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
				RawLinkTypeBits: packetwire.FullLinkTypeBits, OfflineTcpOriginalsVersion: row.selected}
			if row.binding {
				client.response.PacketStreamRegistrationVersion = streamregistration.Version
				client.response.PacketStreamGeneration = make([]byte, streamregistration.GenerationSize)
			}
			err := m.register()
			require.Equal(t, row.offered, client.request.GetOfflineTcpOriginalsVersion() == version)
			if !row.mayRegister {
				require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
				require.Nil(t, m.registration)
				return
			}
			require.NoError(t, err)
			sink := &widthProbeStream{headers: metadata.Pairs("lippycat-packet-stream-registration", "1"), control: &data.StreamControl{
				RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
				OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, OfflineTcpOriginalsVersion: row.readiness,
			}}
			m.dataClient = &widthProbeClient{stream: sink}
			err = m.startStreaming()
			require.Len(t, sink.sent, 1)
			require.Empty(t, sink.sent[0].Packets)
			if !row.mayReplay {
				require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
				require.Nil(t, m.firstControl)
				return
			}
			require.NoError(t, err)
			stream := m.stream.(*bestEffortReplayStream)
			require.Equal(t, version, stream.OfflineTCPOriginalsVersion())
			sink.control = &data.StreamControl{OfflineTcpOriginalsVersion: version}
			_, err = stream.Recv()
			require.Error(t, err)
			m.cancelPacketPass(m.packetPassSnapshot())
			sink.control = &data.StreamControl{RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
				OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion}
			next, err := m.installPacketPass(t.Context(), false)
			require.ErrorIs(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported)
			require.Nil(t, next)
			for _, probe := range sink.sent {
				require.Empty(t, probe.Packets)
			}
		})
	}
}

func TestBestEffortReplayRegistrationRequiresExactFileProfileBeforePublication(t *testing.T) {
	for name, reply := range map[string]*management.RegistrationResponse{
		"legacy":          {PacketViewProfile: 1},
		"invalid version": {PacketViewProfile: 1, OfflineProvenanceVersion: 2},
		"invalid view":    {OfflineProvenanceVersion: 1},
		"events":          {PacketViewProfile: 1, OfflineProvenanceVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_EVENTS},
		"registered":      {PacketViewProfile: 1, OfflineProvenanceVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS},
	} {
		t.Run(name, func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			m.config.BestEffortReplayIdentity = func() (packetwire.BestEffortReplayIdentity, error) {
				t.Fatal("registration sampled the stream's producer")
				return packetwire.BestEffortReplayIdentity{}, nil
			}
			reply.Accepted, reply.AssignedId = true, m.config.HunterID
			reply.Filters = []*management.Filter{{Id: "held-until-ingress"}}
			client.response = reply
			err := m.register()
			require.Equal(t, packetwire.OfflineProvenanceVersion, client.request.GetOfflineProvenanceVersion())
			require.Zero(t, m.filterManager.GetFilterCount())
			if name == "registered" {
				require.NoError(t, err)
				require.Same(t, reply, m.registration)
				return
			}
			require.Error(t, err)
			require.Nil(t, m.registration)
		})
	}
}

func TestBestEffortReplayReadinessRejectsDowngradeAndMalformedControls(t *testing.T) {
	for name, alter := range map[string]func(*data.StreamControl){
		"legacy":        func(c *data.StreamControl) { c.OfflineProvenanceVersion = 0 },
		"future":        func(c *data.StreamControl) { c.OfflineProvenanceVersion = 2 },
		"legacy view":   func(c *data.StreamControl) { c.PacketViewProfile = 0 },
		"wrong width":   func(c *data.StreamControl) { c.RawLinkTypeBits = 8 },
		"invalid flow":  func(c *data.StreamControl) { c.FlowControl = 99 },
		"peer refused":  func(c *data.StreamControl) { c.Error = "refused" },
		"payload ack":   func(c *data.StreamControl) { c.AckSequence = 1 },
		"learned offer": func(c *data.StreamControl) { c.LearnedEvidenceVersions = []uint32{1} },
		"unknown field": func(c *data.StreamControl) { c.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
	} {
		t.Run(name, func(t *testing.T) {
			m, sink, identity := bestEffortReplayManager(t)
			alter(sink.control)
			require.Error(t, m.startStreaming())
			require.Nil(t, m.firstControl)
			require.Zero(t, packetwire.PeerOfflineProvenanceVersion(m.stream))
			require.Len(t, sink.sent, 1)
			got, requested, err := packetwire.ParseBestEffortReplayOpen(sink.sent[0])
			require.NoError(t, err)
			require.True(t, requested)
			require.Equal(t, *identity, got)
		})
	}
}

func TestBestEffortReplayStreamPinsTransportLabelsWithoutChangingPhysicalFacts(t *testing.T) {
	m, sink, identity := bestEffortReplayManager(t)
	require.NoError(t, m.startStreaming())
	require.Same(t, sink.control, m.firstControl)
	require.Equal(t, packetwire.OfflineProvenanceVersion, packetwire.PeerOfflineProvenanceVersion(m.stream))
	require.Equal(t, packetwire.OriginalPacketViewProfile, packetwire.PeerPacketViewProfile(m.stream))
	stream, ok := m.stream.(*bestEffortReplayStream)
	require.True(t, ok)
	require.Empty(t, stream.LearnedEvidenceVersions())
	first := *identity

	// A later pass cannot change the lineage of an already opened sender.
	*identity = packetwire.BestEffortReplayIdentity{ProducerSessionID: "pass-two", CaptureEpoch: "transport-two"}
	packet, at := bestEffortReplayTestPacket(t)
	batch := &data.PacketBatch{HunterId: m.config.HunterID, Sequence: 1, Packets: []*data.CapturedPacket{packet}, Stats: &data.BatchStats{}, SignedCapturePolicy: []byte("existing policy evidence")}
	original := proto.CloneOf(batch)
	require.NoError(t, stream.Send(batch))
	require.Len(t, sink.sent, 2)
	require.True(t, proto.Equal(original, batch), "wrapping must not rewrite the producer-owned batch")
	forwarded := sink.sent[1]
	require.NoError(t, first.ValidateBatch(m.config.HunterID, forwarded))
	require.Same(t, packet, forwarded.Packets[0], "preserve the immutable payload without a second copy")
	require.Equal(t, batch.SignedCapturePolicy, forwarded.SignedCapturePolicy)
	require.Equal(t, "physical-epoch", forwarded.Packets[0].OfflineProvenance.CaptureEpoch)
	recovered, known, err := packetwire.PacketOriginalTimestamp(forwarded.Packets[0])
	require.NoError(t, err)
	require.True(t, known)
	require.True(t, recovered.Equal(at))

	wrong := proto.CloneOf(batch)
	wrong.CaptureEpoch = identity.CaptureEpoch
	require.Error(t, stream.Send(wrong))
	legacy := proto.CloneOf(batch)
	legacy.Packets[0].OfflineProvenance = nil
	require.Error(t, stream.Send(legacy))
	malformed := proto.CloneOf(batch)
	malformed.Packets[0].OfflineProvenance.OriginalCapture.Timestamp.Nanoseconds = 1e9
	require.Error(t, stream.Send(malformed))
	require.Len(t, sink.sent, 2)

	sink.control = &data.StreamControl{AckSequence: 1, FlowControl: data.FlowControl_FLOW_PAUSE}
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.Same(t, sink.control, ack)
	sink.control = &data.StreamControl{OfflineProvenanceVersion: 1}
	_, err = stream.Recv()
	require.Error(t, err)
	sink.control = &data.StreamControl{LearnedEvidenceVersions: []uint32{1}}
	_, err = stream.Recv()
	require.Error(t, err)
}

func bestEffortReplayManager(t *testing.T) (*Manager, *widthProbeStream, *packetwire.BestEffortReplayIdentity) {
	t.Helper()
	m, _ := newLegacyProcessorManager("packets", false)
	m.connCtx = t.Context()
	id := &packetwire.BestEffortReplayIdentity{ProducerSessionID: "first-pass", CaptureEpoch: "transport-epoch"}
	m.config.BestEffortReplayIdentity = func() (packetwire.BestEffortReplayIdentity, error) { return *id, nil }
	m.registration = &management.RegistrationResponse{RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1}
	sink := &widthProbeStream{control: &data.StreamControl{RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1}}
	m.dataClient = &widthProbeClient{stream: sink}
	return m, sink, id
}

func bestEffortReplayTestPacket(t *testing.T) (*data.CapturedPacket, time.Time) {
	t.Helper()
	at := time.Date(2500, 1, 2, 3, 4, 5, 987654321, time.UTC)
	const link = layers.LinkTypeRaw
	raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
	info := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
	facts, err := packetwire.OfflineProvenanceToProto(packetwire.OfflineProvenance{
		CaptureEpoch: "physical-epoch", ObservationTime: at, ObservationTimeKnown: true, Representation: packetwire.OfflineOriginal,
		Packet: offline.PacketProvenance{
			Context:    offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: 1, LinkType: uint32(link), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9},
			SourcePath: "source.pcapng", PhysicalOrdinal: 1, LogicalSequence: 1,
			OriginalCapture: info, EffectiveCapture: info, OriginalLinkType: link, EffectiveLinkType: link,
		},
	})
	require.NoError(t, err)
	return &data.CapturedPacket{Data: raw, TimestampNs: packetwire.OfflineLegacyTimestamp(at), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), LinkType: uint32(link), OfflineProvenance: facts}, at
}

func TestFragmentReplayRequiresExactRegistrationAndEveryReadiness(t *testing.T) {
	for _, test := range []struct {
		name             string
		opted            bool
		selected, recipe uint32
		ok               bool
	}{
		{"unrequested groups", false, 1, 0, false},
		{"unrequested recipe", false, 0, 1, false},
		{"legacy", true, 0, 0, false},
		{"future groups", true, 2, 0, false},
		{"future recipe", true, 1, 2, false},
		{"base peer", true, 1, 0, true},
		{"recipe peer", true, 1, 1, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			m.config.VoIPMode = true
			m.config.PreserveFragmentOriginals = test.opted
			m.config.BestEffortReplayIdentity = func() (packetwire.BestEffortReplayIdentity, error) { return packetwire.BestEffortReplayIdentity{}, nil }
			client.response = &management.RegistrationResponse{Accepted: true, AssignedId: m.config.HunterID, PacketViewProfile: 1, OfflineProvenanceVersion: 1, FragmentOriginalsVersion: test.selected, FragmentViewRecipeVersion: test.recipe, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
			err := m.register()
			require.Equal(t, test.opted, client.request.GetFragmentOriginalsVersion() == packetwire.FragmentOriginalsVersion)
			require.Equal(t, test.opted, client.request.GetFragmentViewRecipeVersion() == packetwire.FragmentViewRecipeVersion)
			if test.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
				require.Nil(t, m.registration)
			}

			m, sink, _ := bestEffortReplayManager(t)
			m.config.PreserveFragmentOriginals = test.opted
			if test.opted {
				m.registration.FragmentOriginalsVersion = packetwire.FragmentOriginalsVersion
				m.registration.FragmentViewRecipeVersion = min(test.recipe, packetwire.FragmentViewRecipeVersion)
			}
			sink.control.FragmentOriginalsVersion = test.selected
			sink.control.FragmentViewRecipeVersion = test.recipe
			err = m.startStreaming()
			if !test.ok {
				require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
				require.Nil(t, m.firstControl)
				require.Len(t, sink.sent, 1)
				return
			}
			require.NoError(t, err)
			ready := m.stream.(*bestEffortReplayStream)
			require.Equal(t, packetwire.FragmentOriginalsVersion, ready.FragmentOriginalsVersion())
			require.Equal(t, test.recipe, ready.FragmentViewRecipeVersion())
			for _, late := range []*data.StreamControl{{FragmentOriginalsVersion: 1}, {FragmentViewRecipeVersion: 1}} {
				sink.control = late
				_, err = ready.Recv()
				require.Error(t, err)
			}
			m.cancelPacketPass(m.packetPassSnapshot())
			// A replacement must echo the same registration regardless of whether
			// it attempts to remove the selected recipe or add an unselected one.
			sink.control = &data.StreamControl{RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1, FragmentOriginalsVersion: 1, FragmentViewRecipeVersion: 1 - test.recipe}
			next, err := m.installPacketPass(t.Context(), false)
			require.ErrorIs(t, err, packetwire.ErrFragmentViewRecipeUnsupported)
			require.Nil(t, next)
			for _, probe := range sink.sent {
				require.Empty(t, probe.Packets)
			}
			require.Len(t, sink.sent, 2)
			sink.control = &data.StreamControl{RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1}
			next, err = m.installPacketPass(t.Context(), false)
			require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
			require.Nil(t, next)
			require.Len(t, sink.sent, 3)
		})
	}
}

func TestLiveStreamRejectsUnsolicitedFragmentRecipe(t *testing.T) {
	m, client := newLegacyProcessorManager("packets", false)
	client.response = &management.RegistrationResponse{
		Accepted: true, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		FragmentViewRecipeVersion: packetwire.FragmentViewRecipeVersion,
	}
	require.ErrorIs(t, m.register(), packetwire.ErrFragmentViewRecipeUnsupported)
	require.Zero(t, client.request.GetFragmentViewRecipeVersion())
	require.Nil(t, m.registration)

	m, sink, _ := bestEffortReplayManager(t)
	m.config.BestEffortReplayIdentity = nil
	m.registration.OfflineProvenanceVersion = 0
	sink.control.OfflineProvenanceVersion = 0
	sink.control.FragmentViewRecipeVersion = packetwire.FragmentViewRecipeVersion
	require.ErrorIs(t, m.startStreaming(), packetwire.ErrFragmentViewRecipeUnsupported)
	require.Nil(t, m.firstControl)
	require.Len(t, sink.sent, 1)
	require.Empty(t, sink.sent[0].Packets)
}

func TestFragmentReplaySizeIncludesPassIdentityBeforeSend(t *testing.T) {
	m, sink, _ := bestEffortReplayManager(t)
	m.config.PreserveFragmentOriginals = true
	m.registration.FragmentOriginalsVersion = packetwire.FragmentOriginalsVersion
	sink.control.FragmentOriginalsVersion = packetwire.FragmentOriginalsVersion
	require.NoError(t, m.startStreaming())
	stream := m.stream.(*bestEffortReplayStream)
	packet, _ := bestEffortReplayTestPacket(t)
	batch := &data.PacketBatch{HunterId: m.config.HunterID, Sequence: 1, Packets: []*data.CapturedPacket{packet}}
	// Use a single backing allocation. The signed policy is an opaque batch
	// field here; the packet itself retains its ordinary ungrouped file facts.
	batch.SignedCapturePolicy = make([]byte, constants.MaxGRPCMessageSize)
	over := proto.Size(batch) - constants.MaxGRPCMessageSize
	batch.SignedCapturePolicy = batch.SignedCapturePolicy[:len(batch.SignedCapturePolicy)-over]
	require.Equal(t, constants.MaxGRPCMessageSize, proto.Size(batch))
	require.NoError(t, packetwire.ValidateBatchWithOfflineFragmentOriginals(batch, stream.PacketViewProfile()))
	attempts := 0
	require.ErrorContains(t, stream.SendReplayBatch(batch, func() { attempts++ }), "message limit")
	require.Zero(t, attempts)
	require.Len(t, sink.sent, 1)
	batch.SignedCapturePolicy = batch.SignedCapturePolicy[:len(batch.SignedCapturePolicy)-256]
	require.NoError(t, stream.SendReplayBatch(batch, func() { attempts++ }))
	require.Equal(t, 1, attempts)
	require.Len(t, sink.sent, 2)
}
