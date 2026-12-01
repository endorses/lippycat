package packetreceipt

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func liveTCPCustodyMessage(t *testing.T, sequence uint64) *data.ReliablePacketMessage {
	t.Helper()
	message := offlineTCPCustodyMessage(t, sequence)
	packet := message.Batch.Packets[0]
	at := time.Date(2500, 1, 2, 3, 4, 5, 987, time.UTC)
	group := &data.LiveTCPOriginals{
		Version: packetwire.LiveTCPOriginalsVersion, CaptureEpoch: "native-activation", HandleIndex: 2,
		PolicyGeneration: 7, OriginalLinkType: packet.LinkType, CompletionOrdinal: packet.OfflineProvenance.PhysicalOrdinal,
	}
	for i, old := range packet.OfflineTcpOriginals.Records {
		captureTime := at.Add(time.Duration(i) * time.Nanosecond)
		old.Capture.Timestamp = &data.OfflineCaptureTime{Seconds: captureTime.Unix(), Nanoseconds: uint32(captureTime.Nanosecond())}
		group.Records = append(group.Records, &data.LiveTCPRecord{Data: old.Data, Capture: old.Capture, PhysicalOrdinal: old.PhysicalOrdinal})
	}
	packet.InterfaceName = "eth0"
	packet.TimestampNs = packetwire.LiveFragmentTimestamp(at, true)
	packet.MatchedFilterIds = []string{"direct"}
	packet.DirectMatchedFilterIds = []string{"direct"}
	packet.LiveTcpOriginals = group
	packet.OfflineTcpOriginals, packet.OfflineProvenance = nil, nil
	return message
}

func TestCustodyLiveTCPOriginalsKeepExistingProfilesAndReceipts(t *testing.T) {
	for name, configuration := range map[string]func(*testing.T) StoreConfig{"private": custodyTestConfig, "encrypted": encryptedCustodyConfig} {
		t.Run(name, func(t *testing.T) {
			config := configuration(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			signer, verifier := receiptAuthority(t, "live-tcp-custody-authority")
			var batches []*data.ReliablePacketMessage
			var receipts []*data.RawPacketReceipt
			accept := func(message *data.ReliablePacketMessage) {
				t.Helper()
				receipt, duplicate, err := store.Accept(message)
				require.NoError(t, err)
				require.False(t, duplicate)
				require.NoError(t, signer.Sign(receipt))
				batches = append(batches, message)
				receipts = append(receipts, receipt)
			}
			legacy := custodyTestMessage(1)
			accept(legacy)
			prepareOtherProfiles := func() {
				t.Helper()
				require.NoError(t, store.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
				require.NoError(t, store.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
				require.NoError(t, store.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
				at := time.Date(2500, 1, 2, 3, 4, 5, 987, time.UTC)
				accept(offlineTCPCustodyMessage(t, uint64(len(batches)+1)))
				accept(custodyFragmentMessage(t, at, uint64(len(batches)+1)))
				accept(liveFragmentCustodyMessage(t, at, uint64(len(batches)+1)))
			}
			if name == "encrypted" {
				prepareOtherProfiles()
				require.Equal(t, offlineTCPCustodyFormat, store.state.Version)
			}
			require.NoError(t, store.PrepareLiveTCPOriginals(0))
			require.ErrorIs(t, store.PrepareLiveTCPOriginals(packetwire.LiveTCPFragmentOriginalsVersion+1), packetwire.ErrLiveTCPOriginalsUnsupported)
			live := liveTCPCustodyMessage(t, uint64(len(batches)+1))
			require.NotEqual(t, live.Identity.CaptureEpoch, live.Batch.Packets[0].LiveTcpOriginals.CaptureEpoch)
			retained, duplicate, err := store.Accept(live)
			require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Nil(t, retained)
			require.False(t, duplicate)

			require.NoError(t, store.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
			require.NoError(t, store.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
			require.ErrorIs(t, store.PrepareLiveTCPOriginals(0), packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Equal(t, liveTCPCustodyFormat, store.state.Version)
			malformed := proto.CloneOf(live)
			record := malformed.Batch.Packets[0].LiveTcpOriginals.Records[1]
			record.Data[len(record.Data)-1] ^= 1
			before, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			retained, duplicate, err = store.Accept(malformed)
			require.ErrorContains(t, err, "exact selected SIP message")
			require.Nil(t, retained)
			require.False(t, duplicate)
			after, err := store.read(custodyName, config.MaxBytes)
			require.NoError(t, err)
			require.Equal(t, before, after)
			accept(live)
			if name == "private" {
				require.Zero(t, store.OfflineProvenanceVersion())
				prepareOtherProfiles()
			}

			require.NoError(t, store.Close())
			reopened, err := Open(config)
			require.NoError(t, err)
			store = reopened
			require.Equal(t, liveTCPCustodyFormat, store.state.Version)
			require.Equal(t, packetwire.LiveTCPOriginalsVersion, store.LiveTCPOriginalsVersion())
			require.Equal(t, packetwire.OfflineTCPOriginalsVersion, store.OfflineTCPOriginalsVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, store.FragmentOriginalsVersion())
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, store.LiveFragmentOriginalsVersion())
			pending, err := store.Pending(len(batches) + 1)
			require.NoError(t, err)
			require.Len(t, pending, len(batches))
			for i, original := range batches {
				require.True(t, proto.Equal(original.Batch, pending[i].Batch))
				require.NoError(t, verifier.Verify(receipts[i], original.Identity, pending[i].Batch))
				same, duplicate, err := store.Accept(original)
				require.NoError(t, err)
				require.True(t, duplicate)
				require.Equal(t, receipts[i].ContentSha256, same.ContentSha256)
				require.NoError(t, store.Processed(original.Identity, original.Batch.Sequence, same.ContentSha256))
			}
			request := retirementRequest(live.Identity)
			_, _, err = store.Accept(request)
			require.ErrorIs(t, err, ErrRetirementPending)
			_, err = store.CompleteRetirement(request.Identity)
			require.NoError(t, err)
			require.NoError(t, store.Close())
			reopened, err = Open(config)
			require.NoError(t, err)
			store = reopened
			require.Equal(t, liveTCPCustodyFormat, store.state.Version)
			require.Equal(t, packetwire.LiveTCPOriginalsVersion, store.LiveTCPOriginalsVersion())
			retired, duplicate, err := store.Accept(request)
			require.NoError(t, err)
			require.True(t, duplicate)
			require.True(t, retired.Retired)
		})
	}
}

func liveFragmentedTCPCustodyMessage(t *testing.T) *data.ReliablePacketMessage {
	t.Helper()
	fragmented := liveTCPCustodyMessage(t, 1)
	fragmented.Identity.ProducerSessionId = "fragmented-live-tcp-session"
	fragmented.Batch.ProducerSessionId = fragmented.Identity.ProducerSessionId
	packet := fragmented.Batch.Packets[0]
	group := packet.LiveTcpOriginals
	group.Version = packetwire.LiveTCPFragmentOriginalsVersion
	tail, head := group.Records[0], group.Records[1]
	fragments := ipv4TCPCustodyFragments(t, tail.Data, 40)
	first, completing := proto.CloneOf(tail), proto.CloneOf(tail)
	completing.PhysicalOrdinal++
	group.CompletionOrdinal = completing.PhysicalOrdinal
	for i, member := range []*data.LiveTCPRecord{first, completing} {
		member.Data = fragments[1-i]
		member.Capture.CaptureLength, member.Capture.OriginalLength = uint32(len(member.Data)), uint32(len(member.Data))
		member.FragmentCompletionOrdinal = proto.Uint64(completing.PhysicalOrdinal)
	}
	group.Records = []*data.LiveTCPRecord{first, completing, head}
	at := time.Unix(1_700_000_000, 28).UTC()
	for i, member := range group.Records {
		captured := at.Add(time.Duration(i-1) * time.Nanosecond)
		member.Capture.Timestamp = &data.OfflineCaptureTime{Seconds: captured.Unix(), Nanoseconds: uint32(captured.Nanosecond())}
	}
	packet.TimestampNs = packetwire.LiveFragmentTimestamp(at, true)
	return fragmented
}

func TestCustodyLiveFragmentedTCPPreparationPreservesVersionsAndReceipts(t *testing.T) {
	const liveV2 = packetwire.LiveTCPFragmentOriginalsVersion
	const finiteV2 = packetwire.OfflineTCPFragmentOriginalsVersion
	for _, finiteFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("finite_first=%t", finiteFirst), func(t *testing.T) {
			configuration := custodyTestConfig
			if finiteFirst {
				configuration = encryptedCustodyConfig
			}
			config := configuration(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			signer, verifier := receiptAuthority(t, "fragmented-live-tcp-custody-authority")
			accept := func(message *data.ReliablePacketMessage) *data.RawPacketReceipt {
				t.Helper()
				receipt, duplicate, err := store.Accept(message)
				require.NoError(t, err)
				require.False(t, duplicate)
				require.NoError(t, signer.Sign(receipt))
				return receipt
			}
			require.NoError(t, store.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
			v1 := liveTCPCustodyMessage(t, 1)
			v1receipt := accept(v1)
			fragmented := liveFragmentedTCPCustodyMessage(t)
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.Equal(t, liveTCPCustodyFormat, store.state.Version)
			before := store.clone()
			_, _, err = store.Accept(fragmented)
			require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Equal(t, before, store.state)

			if finiteFirst {
				require.NoError(t, store.PrepareOfflineTCPOriginals(finiteV2))
			}
			require.NoError(t, store.PrepareLiveTCPOriginals(liveV2))
			if !finiteFirst {
				require.NoError(t, store.PrepareOfflineTCPOriginals(finiteV2))
			}
			require.NoError(t, store.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
			require.ErrorIs(t, store.PrepareLiveTCPOriginals(0), packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Equal(t, liveTCPFragmentCustodyFormat, store.state.Version)
			require.Equal(t, liveV2, store.LiveTCPOriginalsVersion())
			require.Equal(t, finiteV2, store.OfflineTCPOriginalsVersion())
			require.Equal(t, before.Sessions, store.state.Sessions)
			require.False(t, validCustodyFormat(offlineTCPFragmentCustodyFormat, 1, 0, 0, finiteV2, liveV2))

			malformed := proto.CloneOf(fragmented)
			malformed.Batch.Packets = append(malformed.Batch.Packets, v1.Batch.Packets[0])
			_, _, err = store.Accept(malformed)
			require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
			encoded, err := proto.Marshal(malformed.Batch)
			require.NoError(t, err)
			require.Error(t, store.validatePayloadWire(encoded))
			require.Equal(t, before.Sessions, store.state.Sessions)
			fragmentReceipt := accept(fragmented)
			finite := offlineFragmentedTCPCustodyMessage(t, 2)
			finiteReceipt := accept(finite)

			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.Equal(t, liveV2, store.LiveTCPOriginalsVersion())
			require.Equal(t, finiteV2, store.OfflineTCPOriginalsVersion())
			pending, err := store.Pending(3)
			require.NoError(t, err)
			require.Len(t, pending, 3)
			for _, item := range []struct {
				message *data.ReliablePacketMessage
				receipt *data.RawPacketReceipt
			}{{v1, v1receipt}, {fragmented, fragmentReceipt}, {finite, finiteReceipt}} {
				var batch *data.PacketBatch
				for _, record := range pending {
					if proto.Equal(item.message.Identity, record.Identity) && item.message.Batch.Sequence == record.Batch.Sequence {
						batch = record.Batch
						break
					}
				}
				require.True(t, proto.Equal(item.message.Batch, batch))
				if item.message == fragmented {
					packet := batch.Packets[0]
					group := packet.LiveTcpOriginals
					completion := group.Records[1]
					require.Equal(t, group.CompletionOrdinal, completion.PhysicalOrdinal)
					require.Equal(t, group.CompletionOrdinal, completion.GetFragmentCompletionOrdinal())
					require.Less(t, group.CompletionOrdinal, group.Records[2].PhysicalOrdinal)
					require.Equal(t, time.Unix(completion.Capture.Timestamp.Seconds, int64(completion.Capture.Timestamp.Nanoseconds)).UnixNano(), packet.TimestampNs)
				}
				require.NoError(t, verifier.Verify(item.receipt, item.message.Identity, batch))
				replayed, duplicate, err := store.Accept(item.message)
				require.NoError(t, err)
				require.True(t, duplicate)
				require.Equal(t, item.receipt.ContentSha256, replayed.ContentSha256)
			}
			accept(liveTCPCustodyMessage(t, 3))
		})
	}
}

func TestCustodyLiveFragmentedTCPPreparationRecoversAtomicCheckpoint(t *testing.T) {
	const liveV2 = packetwire.LiveTCPFragmentOriginalsVersion
	const finiteV2 = packetwire.OfflineTCPFragmentOriginalsVersion
	for _, publish := range []bool{false, true} {
		t.Run(fmt.Sprintf("published=%t", publish), func(t *testing.T) {
			config := encryptedCustodyConfig(t)
			require.NoError(t, Initialize(config))
			store, err := Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			require.NoError(t, store.PrepareOfflineTCPOriginals(finiteV2))
			injected := errors.New("unconfirmed live TCP v2 custody preparation")
			replace := store.fs.replace
			store.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) {
				require.Equal(t, custodyName, name)
				if publish {
					outcome, err := replace(name, raw)
					require.NoError(t, err)
					require.Equal(t, securestore.Committed, outcome)
				}
				return securestore.Uncertain, injected
			}
			err = store.PrepareLiveTCPOriginals(liveV2)
			require.ErrorIs(t, err, injected)
			require.Equal(t, securestore.Uncertain, securestore.OutcomeOf(err))
			require.Zero(t, store.LiveTCPOriginalsVersion())
			_, _, err = store.Accept(custodyTestMessage(1))
			require.ErrorIs(t, err, injected)
			require.NoError(t, store.Close())
			store, err = Open(config)
			require.NoError(t, err)
			require.Equal(t, finiteV2, store.OfflineTCPOriginalsVersion())
			if publish {
				require.Equal(t, liveV2, store.LiveTCPOriginalsVersion())
			} else {
				require.Zero(t, store.LiveTCPOriginalsVersion())
			}
			require.NoError(t, store.PrepareLiveTCPOriginals(liveV2))
		})
	}
}

func TestCustodyLiveTCPRecoveryChecksReconstructionEvenWithMatchingDigest(t *testing.T) {
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, store.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
	message := liveTCPCustodyMessage(t, 1)
	_, _, err = store.Accept(message)
	require.NoError(t, err)
	record := message.Batch.Packets[0].LiveTcpOriginals.Records[1]
	record.Data[len(record.Data)-1] ^= 1
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
	require.NoError(t, err)
	digest, err := BatchDigest(message.Batch)
	require.NoError(t, err)
	state := store.clone()
	key, err := sessionKey(message.Identity)
	require.NoError(t, err)
	state.Sessions[key].Records[0].Payload = payload
	state.Sessions[key].Records[0].Digest = hex.EncodeToString(digest)
	checkpoint, err := store.encodeState(state)
	require.NoError(t, err)
	outcome, err := store.fs.replace(custodyName, checkpoint)
	require.NoError(t, err)
	require.Equal(t, securestore.Committed, outcome)
	require.NoError(t, store.Close())

	rejected, err := Open(config)
	require.ErrorContains(t, err, "exact selected SIP message")
	require.Nil(t, rejected)
	after, err := os.ReadFile(filepath.Join(config.Directory, custodyName))
	require.NoError(t, err)
	require.Equal(t, checkpoint, after)
}

func TestCustodyLiveTCPOriginalsCapabilityIsOpenOnly(t *testing.T) {
	config := custodyTestConfig(t)
	require.NoError(t, Initialize(config))
	store, err := Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	for _, message := range []*data.ReliablePacketMessage{liveTCPCustodyMessage(t, 1), retirementRequest(custodyTestMessage(1).Identity)} {
		message.LiveTcpOriginalsVersion = packetwire.LiveTCPOriginalsVersion
		require.ErrorContains(t, ValidateIngressShape(message), "open-only")
		receipt, duplicate, err := store.Accept(message)
		require.ErrorContains(t, err, "open-only")
		require.Nil(t, receipt)
		require.False(t, duplicate)
	}
	require.Zero(t, store.Stats().Sessions)
}

func TestCustodyUnpreparedLiveTCPWireRefusesOpaqueSubtree(t *testing.T) {
	for _, kind := range []protowire.Type{protowire.BytesType, protowire.VarintType, protowire.StartGroupType} {
		packet := protowire.AppendTag(nil, packetwire.LiveTCPOriginalsFieldNumber, kind)
		batch := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
		require.ErrorIs(t, validateBatchWireWithOriginals(batch, len(batch), 1, 1, 1, 1, 0), packetwire.ErrLiveTCPOriginalsUnsupported)
	}
}
