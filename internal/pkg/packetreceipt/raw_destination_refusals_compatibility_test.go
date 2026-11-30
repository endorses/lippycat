package packetreceipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestRawDestinationRefusalPreexistingSignedFixture(t *testing.T) {
	// Generated with the pre-counter data.proto from a16f5f0c and a fixed
	// test-only Ed25519 key. Field 27 and saturation both have explicit zero.
	wire, err := hex.DecodeString("0a04656467651004221b0a10726177207061636b657420627974657310d2094204657468302a1c0811180938078a010d6c65676163792d736f75726365900100d801003a0f636170747572652d73657373696f6e420565706f6368")
	require.NoError(t, err)
	wireReceipt, err := hex.DecodeString("080112300a0465646765120f636170747572652d73657373696f6e1a0565706f6368220763656e7472616c2a0763656e7472616c180422205880eb06844316886b8df2edd34c637fe4eac04cb4819773bdd48bec313b7043421a6c65676163792d64657374696e6174696f6e2d636f756e7465724a40ec2f85724145066db67428a6d2bcedcdfdcb75824006c167031b95548ccae302d8beea079e87d618775c2be2b2236b8ba92a2cc22e7f8d30b5e344e3db2bd60b")
	require.NoError(t, err)
	public, err := hex.DecodeString("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
	require.NoError(t, err)

	require.NoError(t, validateBatchWire(wire, len(wire)))
	batch, receipt := &data.PacketBatch{}, &data.RawPacketReceipt{}
	require.NoError(t, proto.Unmarshal(wire, batch))
	require.NoError(t, proto.Unmarshal(wireReceipt, receipt))
	require.Nil(t, batch.Stats.RawDestinationRefusedPacketProducts)
	require.Nil(t, batch.Stats.SelectedPacketProducts)
	require.NotNil(t, batch.Stats.BestEffortHandedOffPacketProducts)
	require.NotNil(t, batch.Stats.CountersSaturated)
	replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	require.NoError(t, err)
	require.Equal(t, wire, replayed)
	verifier := &Verifier{authority: "legacy-destination-counter", key: ed25519.PublicKey(public)}
	require.NoError(t, verifier.Verify(receipt, receipt.Identity, batch))
	batch.Stats.RawDestinationRefusedPacketProducts = proto.Uint64(0)
	require.Error(t, verifier.Verify(receipt, receipt.Identity, batch), "publishing measured zero changes the authenticated snapshot")
	batch.Stats.RawDestinationRefusedPacketProducts = nil
	batch.Stats.SelectedPacketProducts = proto.Uint64(0)
	require.Error(t, verifier.Verify(receipt, receipt.Identity, batch), "selection presence also belongs to the authenticated snapshot")
}

func TestRawDestinationRefusalLegacyReaderPreservesSignedBatch(t *testing.T) {
	legacy := legacyStatsDescriptor(t, "raw_destination_refused_packet_products", "selected_packet_products").Messages().ByName("PacketBatch")
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	const authority = "destination-refusal-authority"
	signer := &Signer{authority: authority, key: private}
	verifier := &Verifier{authority: authority, key: public}
	for _, test := range []struct {
		name      string
		count     *uint64
		saturated bool
	}{
		{name: "absent"},
		{name: "measured zero", count: proto.Uint64(0)},
		{name: "measured products", count: proto.Uint64(13)},
		{name: "saturated", count: proto.Uint64(math.MaxUint64), saturated: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := custodyTestMessage(4)
			message.Batch.Stats = &data.BatchStats{
				TotalCaptured:                       17,
				Dropped:                             9,
				BatchChannelDrops:                   7,
				CounterEpoch:                        "source",
				CountersSaturated:                   proto.Bool(test.saturated),
				BestEffortHandedOffPacketProducts:   proto.Uint64(0),
				RawDestinationRefusedPacketProducts: test.count,
				SelectedPacketProducts:              test.count,
			}
			wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
			require.NoError(t, err)
			digest, err := BatchDigest(message.Batch)
			require.NoError(t, err)
			receipt := &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
			require.NoError(t, signer.Sign(receipt))

			older := dynamicpb.NewMessage(legacy)
			require.NoError(t, proto.Unmarshal(wire, older))
			stats := older.Get(legacy.Fields().ByName("stats")).Message()
			require.True(t, stats.Has(stats.Descriptor().Fields().ByNumber(27)))
			require.Nil(t, stats.Descriptor().Fields().ByNumber(28))
			require.Nil(t, stats.Descriptor().Fields().ByNumber(29))
			require.Equal(t, test.count != nil, len(stats.GetUnknown()) > 0)

			replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
			require.NoError(t, err)
			require.Equal(t, wire, replayed)
			budget := min(len(replayed), 65536)
			require.NoError(t, scanProto(replayed, legacy, &budget, 0))
			require.NoError(t, signedwire.Validate(replayed, legacy))
			require.NoError(t, validateBatchWire(replayed, len(replayed)))
			restored := &data.PacketBatch{}
			require.NoError(t, proto.Unmarshal(replayed, restored))
			require.True(t, proto.Equal(message.Batch, restored))
			require.NoError(t, verifier.Verify(receipt, message.Identity, restored))
			restored.Stats.SelectedPacketProducts = nil
			if test.count == nil {
				restored.Stats.SelectedPacketProducts = proto.Uint64(0)
			}
			require.Error(t, verifier.Verify(receipt, message.Identity, restored))
			restored.Stats.SelectedPacketProducts = test.count

			restored.Stats.RawDestinationRefusedPacketProducts = nil
			if test.count == nil {
				restored.Stats.RawDestinationRefusedPacketProducts = proto.Uint64(0)
			}
			require.Error(t, verifier.Verify(receipt, message.Identity, restored))
		})
	}
}
