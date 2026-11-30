package packetreceipt

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func custodyFragmentMessage(t *testing.T, at time.Time, sequence uint64) *data.ReliablePacketMessage {
	t.Helper()
	message := custodyOfflineMessage(t, at)
	message.Batch.Sequence = sequence
	packet := message.Batch.Packets[0]
	file := packet.OfflineProvenance
	file.Derived, file.Representation = true, uint32(packetwire.OfflineDerivedRepresentative)

	// An eight-byte UDP header and eight bytes of data occupy two IPv4 fragments.
	frame := func(offset uint16, payload []byte) []byte {
		raw := append([]byte{0x45, 0, 0, 0, 0, 8, 0, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}, payload...)
		binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
		binary.BigEndian.PutUint16(raw[6:8], offset)
		return raw
	}
	udp := []byte{0x13, 0xc4, 0x13, 0xc5, 0, 16, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}
	first, last := frame(0x2000, udp[:8]), frame(1, udp[8:])
	packet.Data = frame(0, udp)
	packet.CaptureLength, packet.OriginalLength = uint32(len(packet.Data)), uint32(len(packet.Data))
	file.EffectiveCapture.CaptureLength, file.EffectiveCapture.OriginalLength = packet.CaptureLength, packet.OriginalLength
	file.OriginalCapture.CaptureLength, file.OriginalCapture.OriginalLength = uint32(len(last)), uint32(len(last))
	firstFacts := proto.Clone(file.OriginalCapture).(*data.OfflineCaptureInfo)
	firstFacts.Timestamp.Seconds--
	packet.OfflineFragmentOriginals = &data.OfflineFragmentOriginals{Version: packetwire.FragmentOriginalsVersion, Records: []*data.OfflineFragmentRecord{
		{Data: first, Capture: firstFacts, PhysicalOrdinal: file.PhysicalOrdinal - 1},
		{Data: last, Capture: proto.Clone(file.OriginalCapture).(*data.OfflineCaptureInfo), PhysicalOrdinal: file.PhysicalOrdinal},
	}}
	return message
}

func TestCustodyFragmentPreparationPreservesHistoryAcrossRestartAndRetirement(t *testing.T) {
	for name, configuration := range map[string]func(*testing.T) StoreConfig{"private": custodyTestConfig, "encrypted": encryptedCustodyConfig} {
		t.Run(name, func(t *testing.T) {
			config := configuration(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			signer, verifier := receiptAuthority(t, "fragment-custody-authority")
			legacy := custodyTestMessage(1)
			legacyReceipt, _, err := store.Accept(legacy)
			require.NoError(t, err)
			require.NoError(t, signer.Sign(legacyReceipt))
			require.NoError(t, store.PrepareFragmentOriginals(0))
			require.NoError(t, store.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion))
			at := time.Date(2500, 1, 2, 3, 4, 5, 987, time.UTC)
			derived := custodyFragmentMessage(t, at, 2)
			derived.Batch.Packets[0].OfflineFragmentOriginals = nil
			derivedReceipt, _, err := store.Accept(derived)
			require.NoError(t, err)
			require.NoError(t, signer.Sign(derivedReceipt))

			grouped := custodyFragmentMessage(t, at, 3)
			before, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			refused, duplicate, err := store.Accept(grouped)
			require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
			require.Nil(t, refused)
			require.False(t, duplicate)
			after, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Zero(t, store.FragmentOriginalsVersion())
			require.NoError(t, store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
			require.Equal(t, fragmentCustodyFormat, store.state.Version)
			require.Equal(t, packetwire.OfflineProvenanceVersion, store.OfflineProvenanceVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, store.FragmentOriginalsVersion())
			require.NoError(t, store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
			require.ErrorIs(t, store.PrepareFragmentOriginals(0), packetwire.ErrFragmentOriginalsUnsupported)
			require.ErrorIs(t, store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion+1), packetwire.ErrFragmentOriginalsUnsupported)
			for _, flag := range []func(*data.ReliablePacketMessage){
				func(message *data.ReliablePacketMessage) { message.FragmentOriginalsVersion = 1 },
				func(message *data.ReliablePacketMessage) { message.FragmentViewRecipeVersion = 1 },
			} {
				invalid := proto.Clone(grouped).(*data.ReliablePacketMessage)
				flag(invalid)
				received, duplicate, err := store.Accept(invalid)
				require.ErrorContains(t, err, "open-only")
				require.Nil(t, received)
				require.False(t, duplicate)
			}
			fragmentReceipt, duplicate, err := store.Accept(grouped)
			require.NoError(t, err)
			require.False(t, duplicate)
			require.NoError(t, signer.Sign(fragmentReceipt))

			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			pending, err := store.Pending(8)
			require.NoError(t, err)
			require.Len(t, pending, 3)
			for i, message := range []*data.ReliablePacketMessage{legacy, derived, grouped} {
				receipt := []*data.RawPacketReceipt{legacyReceipt, derivedReceipt, fragmentReceipt}[i]
				require.True(t, proto.Equal(message.Batch, pending[i].Batch))
				require.NoError(t, verifier.Verify(receipt, message.Identity, pending[i].Batch))
				duplicateReceipt, duplicate, err := store.Accept(message)
				require.NoError(t, err)
				require.True(t, duplicate)
				require.Equal(t, receipt.ContentSha256, duplicateReceipt.ContentSha256)
				require.NoError(t, store.Processed(message.Identity, message.Batch.Sequence, receipt.ContentSha256))
			}
			mutated := proto.Clone(grouped).(*data.ReliablePacketMessage)
			mutated.Batch.Packets[0].OfflineFragmentOriginals.Records[1].Data[27]++
			require.Error(t, verifier.Verify(fragmentReceipt, grouped.Identity, mutated.Batch))
			_, _, err = store.Accept(mutated)
			require.ErrorContains(t, err, "conflicting raw packet identity reuse")

			request := retirementRequest(grouped.Identity)
			_, _, err = store.Accept(request)
			require.ErrorIs(t, err, ErrRetirementPending)
			_, err = store.CompleteRetirement(request.Identity)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.Equal(t, fragmentCustodyFormat, store.state.Version)
			require.Equal(t, packetwire.FragmentOriginalsVersion, store.FragmentOriginalsVersion())
			require.ErrorIs(t, store.PrepareFragmentOriginals(0), packetwire.ErrFragmentOriginalsUnsupported)
			pending, err = store.Pending(8)
			require.NoError(t, err)
			require.Empty(t, pending)
			retired, duplicate, err := store.Accept(request)
			require.NoError(t, err)
			require.True(t, duplicate)
			require.True(t, retired.Retired)
		})
	}
}

func TestCustodyUnpreparedFragmentWireRefusesBeforeDecodingFragmentSubtree(t *testing.T) {
	for _, kind := range []protowire.Type{protowire.BytesType, protowire.VarintType, protowire.StartGroupType} {
		packet := protowire.AppendTag(nil, packetwire.OfflineFragmentOriginalsFieldNumber, kind)
		batch := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
		require.ErrorIs(t, validateBatchWireProfile(batch, len(batch), 1, 0, 0), packetwire.ErrFragmentOriginalsUnsupported)
	}
}

func TestCustodyFragmentPreparationAtomicallyPublishesBothProfiles(t *testing.T) {
	for name, outcome := range map[string]securestore.Outcome{
		"refused": securestore.NotCommitted, "uncertain": securestore.Uncertain, "committed": securestore.Committed,
	} {
		t.Run(name, func(t *testing.T) {
			config := custodyTestConfig(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			injected := errors.New("custody replacement fault")
			replace := store.fs.replace
			calls := 0
			store.fs.replace = func(name string, payload []byte) (securestore.Outcome, error) {
				calls++
				if outcome != securestore.NotCommitted {
					actual, err := replace(name, payload)
					require.NoError(t, err)
					require.Equal(t, securestore.Committed, actual)
				}
				return outcome, injected
			}
			err = store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion)
			require.ErrorIs(t, err, injected)
			var commitErr *securestore.CommitError
			require.ErrorAs(t, err, &commitErr)
			require.Equal(t, outcome, commitErr.Outcome)
			require.Equal(t, 1, calls, "a single replacement publishes both profile fields")
			if outcome == securestore.Uncertain {
				require.Zero(t, store.FragmentOriginalsVersion())
				require.Zero(t, store.OfflineProvenanceVersion())
				_, _, err := store.Accept(custodyTestMessage(1))
				require.ErrorIs(t, err, injected)
			}
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			if outcome == securestore.NotCommitted {
				require.Zero(t, store.FragmentOriginalsVersion())
				require.Zero(t, store.OfflineProvenanceVersion())
				return
			}
			require.Equal(t, fragmentCustodyFormat, store.state.Version)
			require.Equal(t, packetwire.FragmentOriginalsVersion, store.FragmentOriginalsVersion())
			require.Equal(t, packetwire.OfflineProvenanceVersion, store.OfflineProvenanceVersion())
			require.NoError(t, store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
		})
	}
}
