package packetreceipt

import (
	"encoding/hex"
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
			require.ErrorIs(t, store.PrepareLiveTCPOriginals(2), packetwire.ErrLiveTCPOriginalsUnsupported)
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
