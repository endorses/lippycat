package packetspool

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func liveTCPOriginalsSpoolBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	batch := tcpOriginalsSpoolBatch(t)
	packet := batch.Packets[0]
	originals := packet.OfflineTcpOriginals.Records
	group := &data.LiveTCPOriginals{
		Version: packetwire.LiveTCPOriginalsVersion, CaptureEpoch: "native-capture-activation", HandleIndex: 2,
		PolicyGeneration: 7, OriginalLinkType: packet.LinkType, CompletionOrdinal: originals[len(originals)-1].PhysicalOrdinal,
	}
	for _, record := range originals {
		group.Records = append(group.Records, &data.LiveTCPRecord{
			Data: record.Data, Capture: record.Capture, PhysicalOrdinal: record.PhysicalOrdinal,
		})
	}
	packet.LiveTcpOriginals, packet.OfflineTcpOriginals, packet.OfflineProvenance = group, nil, nil
	packet.InterfaceName = "eth0"
	packet.MatchedFilterIds, packet.DirectMatchedFilterIds = []string{"direct"}, []string{"direct"}
	return batch
}

func TestPacketSpoolLiveTCPProfilePreservesBacklogAndRotation(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%t", encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			id := s.Identity()
			var accepted []*data.PacketBatch
			retain := func(batch *data.PacketBatch) {
				t.Helper()
				before := proto.CloneOf(batch)
				result, err := s.Enqueue(batch)
				require.NoError(t, err)
				require.True(t, result.Committed && result.Stored)
				require.True(t, proto.Equal(before, batch), "enqueue leaves producer-owned input untouched")
				accepted = append(accepted, result.Batch)
			}
			retain(packet("legacy pending"))
			if encrypted {
				require.NoError(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
				retain(tcpOriginalsSpoolBatch(t))
			}
			legacyPath := filepath.Join(cfg.Directory, recordName(1))
			oldBytes, err := os.ReadFile(legacyPath)
			require.NoError(t, err)
			before := cloneState(s.state)

			live := liveTCPOriginalsSpoolBatch(t)
			require.Empty(t, live.HunterId, "verify a producer that leaves origin assignment to the spool")
			refused, err := s.Enqueue(live)
			require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Equal(t, Result{}, refused)
			require.Equal(t, before, s.state)
			require.NoError(t, s.PrepareLiveTCPOriginals(0))
			require.ErrorIs(t, s.PrepareLiveTCPOriginals(2), packetwire.ErrLiveTCPOriginalsUnsupported)
			require.NoError(t, s.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
			require.NoError(t, s.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
			require.ErrorIs(t, s.PrepareLiveTCPOriginals(0), packetwire.ErrLiveTCPOriginalsUnsupported)
			require.EqualValues(t, liveTCPCheckpointVersion, s.state.Version)
			require.Equal(t, before.Records, s.state.Records)
			require.Equal(t, id, s.Identity())
			sameBytes, err := os.ReadFile(legacyPath)
			require.NoError(t, err)
			require.Equal(t, oldBytes, sameBytes)

			retain(live)
			liveStored := accepted[len(accepted)-1]
			require.Equal(t, id.CaptureEpoch, liveStored.CaptureEpoch)
			require.Equal(t, "native-capture-activation", liveStored.Packets[0].LiveTcpOriginals.CaptureEpoch)
			require.NotEqual(t, liveStored.CaptureEpoch, liveStored.Packets[0].LiveTcpOriginals.CaptureEpoch)
			if !encrypted {
				require.Zero(t, s.OfflineProvenanceVersion())
				require.NoError(t, s.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion))
				retain(tcpOriginalsSpoolBatch(t))
			}
			require.NoError(t, s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
			retain(fragmentSpoolBatch(t))
			require.NoError(t, s.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
			retain(liveFragmentSpoolBatch(t))
			require.EqualValues(t, liveTCPCheckpointVersion, s.state.Version)

			last := uint64(len(accepted))
			require.NoError(t, s.SealForRetirement(t.Context(), id, last))
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, packetwire.LiveTCPOriginalsVersion, s.LiveTCPOriginalsVersion())
			recovered, err := s.BatchesAfter(0, len(accepted))
			require.NoError(t, err)
			require.Len(t, recovered, len(accepted))
			for i, old := range accepted {
				require.True(t, proto.Equal(old, recovered[i]))
				beforeDigest, err := packetreceipt.BatchDigest(old)
				require.NoError(t, err)
				afterDigest, err := packetreceipt.BatchDigest(recovered[i])
				require.NoError(t, err)
				require.Equal(t, beforeDigest, afterDigest)
			}

			ack(t, s, last)
			require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "next-pass"), ErrRetirementPending)
			require.NoError(t, s.ConfirmRetirement(id))
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next-pass"))
			s = reopenEpochSpool(t, cfg, s)
			require.EqualValues(t, liveTCPCheckpointVersion, s.state.Version)
			require.Equal(t, packetwire.LiveTCPOriginalsVersion, s.LiveTCPOriginalsVersion())
			require.Equal(t, packetwire.OfflineTCPOriginalsVersion, s.OfflineTCPOriginalsVersion())
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, s.LiveFragmentOriginalsVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, s.FragmentOriginalsVersion())
			require.NotEqual(t, id.SessionID, s.Identity().SessionID)
			retain(live)
			require.EqualValues(t, 1, s.Status().LastSequence)
		})
	}
}

func TestPacketSpoolLiveTCPVerifiesBeforeOversizeLoss(t *testing.T) {
	s := createSpool(t, testConfig(t))
	require.NoError(t, s.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion))
	good := liveTCPOriginalsSpoolBatch(t)
	s.config.MaxRecordBytes = uint64(proto.Size(good) - 1)
	bad := proto.CloneOf(good)
	first := bad.Packets[0].LiveTcpOriginals.Records[0]
	first.Data[len(first.Data)-1] ^= 1
	require.NoError(t, s.validateProfileHeaders(bad), "bad TCP payload still has a valid storage shape")
	result, err := s.Enqueue(bad)
	require.Error(t, err)
	require.Equal(t, Result{}, result)
	require.Zero(t, s.Status().LastSequence)
	coverage, err := s.PendingLosses()
	require.NoError(t, err)
	require.Empty(t, coverage.Ranges)

	result, err = s.Enqueue(good)
	require.NoError(t, err)
	require.True(t, result.Committed && result.Dropped)
	require.EqualValues(t, 1, result.Sequence)
	coverage, err = s.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "record_too_large"}}, coverage.Ranges)
}
