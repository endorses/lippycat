package source

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type sipMetadataTestSelection func(callregistry.SelectionInput) bool

func (f sipMetadataTestSelection) Select(input callregistry.SelectionInput) bool { return f(input) }

func TestNativeSIPMetadataRefusalAtCapturedPublication(t *testing.T) {
	s := payloadSource(t, 1<<20)
	s.config.ProtocolMode = "voip"
	require.Nil(t, s.Stats().NativeSIPMetadataRetentionRefusedPacketProducts)
	owner := sipretention.New(1<<20, 1<<20)
	require.NoError(t, s.SetSIPRetention(owner))
	before := s.localBatchStats()
	require.Equal(t, proto.Uint64(0), before.NativeSipMetadataRetentionRefusedPacketProducts)
	config := voipprocessor.DefaultConfig()
	config.SIPRetention = owner
	adapter := voipprocessor.NewSourceAdapter(voipprocessor.New(config))
	t.Cleanup(adapter.Close)
	s.SetVoIPProcessor(adapter)
	s.SetApplicationFilter(&sourcePolicyFilter{direct: true})
	var held uint64
	s.SetSelectionPolicy(sipMetadataTestSelection(func(in callregistry.SelectionInput) bool {
		require.True(t, in.DirectMatch)
		snapshot := owner.Snapshot()
		require.Positive(t, snapshot.PayloadBytes, "the native SIP result is still retained")
		held = snapshot.PayloadLimit - snapshot.PayloadBytes
		require.NoError(t, owner.Reserve(held, 0))
		return true
	}))
	s.processCapturedPacket(buildUDPSIPPacket(t, string(sourcePolicyMessage())), nil)
	require.Positive(t, held, "the packet reached selection before final publication")
	owner.Release(held, 0)
	require.Empty(t, s.batches)
	status, after := s.Stats(), s.localBatchStats()
	require.Equal(t, proto.Uint64(1), status.NativeSIPMetadataRetentionRefusedPacketProducts)
	require.Equal(t, status.NativeSIPMetadataRetentionRefusedPacketProducts, after.NativeSipMetadataRetentionRefusedPacketProducts)
	require.EqualValues(t, 1, status.BatchChannelDrops)
	require.Equal(t, status.CounterEpoch, after.CounterEpoch)
	require.Equal(t, proto.Uint64(0), before.NativeSipMetadataRetentionRefusedPacketProducts)
	require.Equal(t, proto.Uint64(0), status.ForwardingMetadataRefusedPacketProducts)
}

func TestNativeSIPMetadataRefusalAtInjectedAndPolicyPublication(t *testing.T) {
	for _, path := range []string{"injected", "policy"} {
		t.Run(path, func(t *testing.T) {
			s := payloadSource(t, 1<<20)
			s.config.ProtocolMode = "voip"
			owner := sipretention.New(1<<20, 1)
			require.NoError(t, s.SetSIPRetention(owner))
			meta := &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "policy", Method: "INVITE"}}
			done := 0
			s.stats.nativeSIPMetadataRetentionRefused.Store(math.MaxUint64 - 1)
			publish := func() {
				if path == "injected" {
					s.processTCPInjection(InjectedPacket{PacketInfo: retentionTCPInjectionPacket(t), Metadata: meta, SIPRetentionOwner: owner, AfterProcess: func() { done++ }})
				} else {
					s.appendPolicyPacket(&policyCapture{packet: &data.CapturedPacket{Metadata: meta}, metadataOwner: owner}, func() { done++ })
				}
			}
			publish()
			first := s.localBatchStats()
			require.Equal(t, uint64(math.MaxUint64), first.GetNativeSipMetadataRetentionRefusedPacketProducts())
			require.False(t, first.GetCountersSaturated())
			publish()
			require.True(t, s.localBatchStats().GetCountersSaturated())
			require.False(t, first.GetCountersSaturated())
			require.EqualValues(t, 2, owner.Snapshot().MetadataRejected)
			// A closed owner has no capacity verdict.
			owner.CloseAdmission()
			publish()
			require.Equal(t, 3, done)
			require.Empty(t, s.batches)
			require.Zero(t, s.Stats().PacketsDropped)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestClosedSIPMetadataOwnerRetainsLegacyDropWithoutCapacityLoss(t *testing.T) {
	s := payloadSource(t, 1<<20)
	owner := sipretention.New(1, 1)
	require.NoError(t, s.SetSIPRetention(owner))
	owner.CloseAdmission()
	_, err := s.reserveSIPMetadata(owner, &data.PacketMetadata{}, true)
	require.ErrorIs(t, err, sipretention.ErrClosed)
	status := s.Stats()
	require.EqualValues(t, 1, status.PacketsDropped)
	require.Equal(t, proto.Uint64(0), status.NativeSIPMetadataRetentionRefusedPacketProducts)
	require.False(t, status.CountersSaturated)
}
