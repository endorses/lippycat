package packetreceipt

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func liveFragmentCustodyMessage(t *testing.T, at time.Time, sequence uint64) *data.ReliablePacketMessage {
	t.Helper()
	message := custodyFragmentMessage(t, at, sequence)
	packet := message.Batch.Packets[0]
	packet.LiveFragmentOriginals = &data.LiveFragmentOriginals{
		Version:          packetwire.LiveFragmentOriginalsVersion,
		CaptureEpoch:     "live-capture",
		PolicyGeneration: 7,
		OriginalLinkType: packet.LinkType,
		Records:          packet.OfflineFragmentOriginals.Records,
	}
	packet.InterfaceName = "eth0"
	packet.OfflineProvenance, packet.OfflineFragmentOriginals = nil, nil
	return message
}

func TestCustodyLiveFragmentProfilePreservesMixedHistory(t *testing.T) {
	for name, configuration := range map[string]func(*testing.T) StoreConfig{"private": custodyTestConfig, "encrypted": encryptedCustodyConfig} {
		t.Run(name, func(t *testing.T) {
			config := configuration(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			signer, verifier := receiptAuthority(t, "live-fragment-custody-authority")
			var inputs []*data.ReliablePacketMessage
			var receipts []*data.RawPacketReceipt
			accept := func(message *data.ReliablePacketMessage) {
				t.Helper()
				receipt, duplicate, err := store.Accept(message)
				require.NoError(t, err)
				require.False(t, duplicate)
				require.NoError(t, signer.Sign(receipt))
				inputs = append(inputs, message)
				receipts = append(receipts, receipt)
			}
			accept(custodyTestMessage(1))
			at := time.Date(2500, 1, 2, 3, 4, 5, 987, time.UTC)
			if name == "encrypted" {
				require.NoError(t, store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
				accept(custodyFragmentMessage(t, at, 2))
			}
			live := liveFragmentCustodyMessage(t, at, uint64(len(inputs)+1))
			before, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			receipt, duplicate, err := store.Accept(live)
			require.ErrorIs(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported)
			require.Nil(t, receipt)
			require.False(t, duplicate)
			after, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.NoError(t, store.PrepareLiveFragmentOriginals(0))
			require.ErrorIs(t, store.PrepareLiveFragmentOriginals(2), packetwire.ErrLiveFragmentOriginalsUnsupported)
			require.NoError(t, store.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
			require.Equal(t, liveFragmentCustodyFormat, store.state.Version)
			require.ErrorIs(t, store.PrepareLiveFragmentOriginals(0), packetwire.ErrLiveFragmentOriginalsUnsupported)
			accept(live)
			if name == "private" {
				require.Zero(t, store.OfflineProvenanceVersion())
				require.Zero(t, store.FragmentOriginalsVersion())
				require.NoError(t, store.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion))
				require.Equal(t, liveFragmentCustodyFormat, store.state.Version)
				require.NoError(t, store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
				accept(custodyFragmentMessage(t, at, 3))
			}
			require.Equal(t, liveFragmentCustodyFormat, store.state.Version)

			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			pending, err := store.Pending(8)
			require.NoError(t, err)
			require.Len(t, pending, len(inputs))
			for i, input := range inputs {
				require.True(t, proto.Equal(input.Batch, pending[i].Batch))
				require.NoError(t, verifier.Verify(receipts[i], input.Identity, pending[i].Batch))
				deduplicated, duplicate, err := store.Accept(input)
				require.NoError(t, err)
				require.True(t, duplicate)
				require.Equal(t, receipts[i].ContentSha256, deduplicated.ContentSha256)
				require.NoError(t, store.Processed(input.Identity, input.Batch.Sequence, receipts[i].ContentSha256))
			}
			mutated := proto.CloneOf(live)
			mutated.Batch.Packets[0].LiveFragmentOriginals.Records[1].Data[27]++
			_, _, err = store.Accept(mutated)
			require.ErrorContains(t, err, "conflicting raw packet identity reuse")

			request := retirementRequest(live.Identity)
			_, _, err = store.Accept(request)
			require.ErrorIs(t, err, ErrRetirementPending)
			_, err = store.CompleteRetirement(request.Identity)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.Equal(t, liveFragmentCustodyFormat, store.state.Version)
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, store.LiveFragmentOriginalsVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, store.FragmentOriginalsVersion())
			retired, duplicate, err := store.Accept(request)
			require.NoError(t, err)
			require.True(t, duplicate)
			require.True(t, retired.Retired)
		})
	}
}

func TestCustodyLiveFragmentCapabilityIsOpenOnly(t *testing.T) {
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	for _, message := range []*data.ReliablePacketMessage{custodyTestMessage(1), retirementRequest(custodyTestMessage(1).Identity)} {
		message.LiveFragmentOriginalsVersion = packetwire.LiveFragmentOriginalsVersion
		require.ErrorContains(t, ValidateIngressShape(message), "open-only")
		receipt, duplicate, err := store.Accept(message)
		require.ErrorContains(t, err, "open-only")
		require.Nil(t, receipt)
		require.False(t, duplicate)
	}
	require.Zero(t, store.Stats().Sessions)
}

func TestCustodyUnpreparedLiveFragmentWireRefusesOpaqueSubtree(t *testing.T) {
	for _, kind := range []protowire.Type{protowire.BytesType, protowire.VarintType, protowire.StartGroupType} {
		packet := protowire.AppendTag(nil, packetwire.LiveFragmentOriginalsFieldNumber, kind)
		batch := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
		require.ErrorIs(t, validateBatchWireProfile(batch, len(batch), 0, 0, 0), packetwire.ErrLiveFragmentOriginalsUnsupported)
	}
}
