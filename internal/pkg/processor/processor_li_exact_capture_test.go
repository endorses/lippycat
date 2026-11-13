//go:build (processor || tap || all) && li && linux

package processor

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func newExactLIMediaFixture(t *testing.T) (*Processor, *persistentProcessorFixture, *management.PolicySnapshot, []byte, *data.CapturedPacket) {
	t.Helper()
	f := newPersistentProcessorFixture(t)
	f.mu.Lock()
	f.endTime = time.Now().Add(time.Hour).UTC()
	f.mu.Unlock()
	f.config.LITaskFilterDistributionScope = "local_only"
	p := f.open(t)
	require.NoError(t, p.startLIManager())
	config, signer := policyfixture.Config(t)
	config.Owner = "li"
	config.StorageProtection = "encrypted"
	config.StorageKeys = securestore.KeyConfig{Active: storageKeyRef(t, "selection-policy", 27)}
	require.NoError(t, filterpolicy.Initialize(config))
	state, err := filterpolicy.Open(config)
	require.NoError(t, err)
	p.sharedPolicy = &processorPolicy{processor: p, config: config, state: state, signer: signer, ready: make(chan struct{})}
	p.config.LIHandover = li.HandoverConfig{Enabled: true, LeaseDuration: time.Minute, ClockUncertainty: 100 * time.Millisecond, SourceIDs: []string{"edge-a"}}
	p.config.MediaRules.Sources = []MediaSourceMapping{{HunterID: "edge-a", Interface: "eth-test", HunterDomain: 0, Domain: 0}}
	now := time.Now().Add(-time.Second)
	require.NoError(t, p.publishLIHandoverPolicy(now))
	signed := state.Latest()
	require.NotNil(t, signed)
	snapshot := signed.Snapshot
	require.Empty(t, snapshot.Filters)
	require.Len(t, snapshot.SelectionGrants, 1)
	grant := snapshot.SelectionGrants[0]
	rule := &management.MediaRule{Id: "selected-call", Session: &management.MediaRuleSession{ProcessorId: p.config.ProcessorID, Generation: 1}, Revision: 1, Call: &management.MediaRuleCall{RegistrySession: 1, RegistryGeneration: 1, CallId: "private-call", SelectionRevision: 1, CapturePolicyRevision: snapshot.Revision, SelectionGrants: []*management.CaptureSelectionRef{{Id: grant.Id, Revision: grant.Revision}}}, Scopes: []*management.MediaRuleScope{{HunterId: "edge-a", Domain: 0}}, Endpoints: []*management.MediaRuleEndpoint{{Domain: 0, Address: "192.0.2.1", Port: 18000, Kind: management.MediaRuleEndpointKind_MEDIA_RULE_ENDPOINT_RTP}}, NotBeforeNs: grant.NotBeforeNs, ExpiresAtNs: grant.ExpiresAtNs}
	rule, err = state.Verifier().SignMediaRule(signer, rule)
	require.NoError(t, err)
	proof, err := proto.Marshal(rule)
	require.NoError(t, err)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2")}
	udp := &layers.UDP{SrcPort: 18000, DstPort: 19000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	raw := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(raw, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload([]byte{0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1})))
	encoded, err := proto.Marshal(signed)
	require.NoError(t, err)
	packet := &data.CapturedPacket{Data: raw.Bytes(), LinkType: uint32(layers.LinkTypeRaw), TimestampNs: time.Now().UnixNano(), ObservationDomainKnown: true, InheritedMatchedFilterIds: []string{grant.Id}, CaptureSelectionProof: proof}

	return p, f, snapshot, encoded, packet
}

func TestLIExactOriginalCaptureProofAndDisplayTime(t *testing.T) {
	p, f, snapshot, policy, legacy := newExactLIMediaFixture(t)
	physical := time.Unix(0, legacy.TimestampNs)
	effective := physical.Add(time.Hour)
	packet := attachExactMediaSidecar(t, legacy, physical, effective)
	before := proto.Clone(packet)
	batch := &data.PacketBatch{HunterId: "edge-a", SignedCapturePolicy: policy, Packets: []*data.CapturedPacket{packet}}
	require.NoError(t, p.validateLICapturePolicy(batch), "signed physical capture remains valid when effective analysis time differs")
	ids, err := p.validateLICaptureSelectionProof(snapshot, packet, "edge-a")
	require.NoError(t, err)
	require.Equal(t, legacy.InheritedMatchedFilterIds, ids)
	display := &types.PacketDisplay{RawData: packet.Data, LinkType: layers.LinkTypeRaw, Timestamp: physical, NodeID: "edge-a", ObservationDomainKnown: true, ViewRecipe: &packetview.Recipe{Version: 1}}
	authority, err := p.liSelectionCaptureAuthority(display, nil, legacy.InheritedMatchedFilterIds, policy, legacy.CaptureSelectionProof)
	require.NoError(t, err)
	require.NotNil(t, authority)
	display.Timestamp = effective
	_, err = p.liSelectionCaptureAuthority(display, nil, legacy.InheritedMatchedFilterIds, policy, legacy.CaptureSelectionProof)
	require.Error(t, err, "analysis time cannot replace physical capture at later proof validation")
	require.True(t, proto.Equal(before, packet))
	for name, mutate := range map[string]func(*data.CapturedPacket){
		"outside physical": func(p *data.CapturedPacket) {
			p.OfflineProvenance.OriginalCapture.Timestamp = &data.OfflineCaptureTime{Seconds: effective.Unix(), Nanoseconds: uint32(effective.Nanosecond())}
			p.OfflineProvenance.EffectiveCapture.Timestamp = &data.OfflineCaptureTime{Seconds: physical.Unix(), Nanoseconds: uint32(physical.Nanosecond())}
			p.TimestampNs = packetwire.OfflineLegacyTimestamp(effective)
		},
		"missing": func(p *data.CapturedPacket) {
			p.OfflineProvenance.Context.TimestampMissing = true
			p.OfflineProvenance.OriginalCapture.Timestamp = nil
			p.TimestampNs = 0
		},
		"representative": func(p *data.CapturedPacket) {
			p.OfflineProvenance.Representation = 2
			p.PacketViewRecipe = nil
			p.TimestampNs = packetwire.OfflineLegacyTimestamp(effective)
		},
		"malformed": func(p *data.CapturedPacket) { p.TimestampNs++ },
		"shadow":    func(p *data.CapturedPacket) { p.ProtoReflect().SetUnknown([]byte{0x9a, 1, 0}) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := proto.Clone(batch).(*data.PacketBatch)
			mutate(bad.Packets[0])
			require.ErrorIs(t, p.validateLICapturePolicy(bad), li.ErrCaptureAuthority)
		})
	}
	for name, at := range map[string]time.Time{"wide": time.Date(2600, 1, 1, 0, 0, 0, 0, time.UTC), "known go-zero": {}, "known epoch": time.Unix(0, 0)} {
		t.Run(name, func(t *testing.T) {
			bad := attachExactMediaSidecar(t, legacy, at, physical)
			display.Timestamp = at
			_, displayErr := p.liSelectionCaptureAuthority(display, nil, legacy.InheritedMatchedFilterIds, policy, legacy.CaptureSelectionProof)
			require.ErrorIs(t, displayErr, li.ErrCaptureAuthority, "display proof cannot wrap unsupported physical time")
			require.ErrorIs(t, p.validateLICapturePolicy(&data.PacketBatch{HunterId: "edge-a", SignedCapturePolicy: policy, Packets: []*data.CapturedPacket{bad}}), li.ErrCaptureAuthority)
		})
	}
	task, err := p.liManager.GetTaskDetails(f.xid)
	require.NoError(t, err)
	cutoff := li.TaskAuthorizationCutoff(task)
	require.False(t, cutoff.IsZero())
	rule, err := filterpolicy.DecodeMediaRule(legacy.CaptureSelectionProof)
	require.NoError(t, err)
	_, err = p.liManager.ValidateCaptureSelectionAuthority(snapshot.CaptureAuthority, snapshot.Filters, snapshot.SelectionGrants, rule.Call.SelectionGrants, "edge-a", 0, physical, cutoff, p.config.LIHandover)
	require.ErrorIs(t, err, li.ErrCaptureAuthority, "original physical time cannot extend current task expiry")
	// Current task authority remains independent of historical capture clocks.
	display.Timestamp = physical
	require.NoError(t, p.liManager.DeactivateTask(f.xid))
	require.ErrorIs(t, p.validateLICapturePolicy(batch), li.ErrCaptureAuthority)
	_, err = p.liSelectionCaptureAuthority(display, nil, legacy.InheritedMatchedFilterIds, policy, legacy.CaptureSelectionProof)
	require.ErrorIs(t, err, li.ErrCaptureAuthority)
}

func TestLIDisplayCaptureTimeRejectsWrappingWithoutChangingLegacyEpoch(t *testing.T) {
	for _, at := range []time.Time{{}, time.Date(2600, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		_, err := liDisplayCaptureTime(&types.PacketDisplay{Timestamp: at})
		require.ErrorIs(t, err, li.ErrCaptureAuthority)
	}
	epoch := time.Unix(0, 0)
	got, err := liDisplayCaptureTime(&types.PacketDisplay{Timestamp: epoch})
	require.NoError(t, err)
	require.True(t, got.Equal(epoch))
}
