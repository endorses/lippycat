package packetspool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func liveTCPOriginalsSpoolBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	return liveTCPSpoolBatch(tcpOriginalsSpoolBatch(t), packetwire.LiveTCPOriginalsVersion)
}

func liveTCPSpoolBatch(batch *data.PacketBatch, version uint32) *data.PacketBatch {
	packet := batch.Packets[0]
	originals := packet.OfflineTcpOriginals.Records
	group := &data.LiveTCPOriginals{
		Version: version, CaptureEpoch: "native-capture-activation", HandleIndex: 2,
		PolicyGeneration: 7, OriginalLinkType: packet.LinkType, CompletionOrdinal: packet.OfflineProvenance.PhysicalOrdinal,
	}
	for _, record := range originals {
		group.Records = append(group.Records, &data.LiveTCPRecord{
			Data: record.Data, Capture: record.Capture, PhysicalOrdinal: record.PhysicalOrdinal,
			FragmentCompletionOrdinal: record.FragmentCompletionOrdinal,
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
			require.ErrorIs(t, s.PrepareLiveTCPOriginals(packetwire.LiveTCPFragmentOriginalsVersion), packetwire.ErrLiveTCPOriginalsUnsupported)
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
			require.ErrorIs(t, s.PrepareLiveTCPOriginals(packetwire.LiveTCPFragmentOriginalsVersion), packetwire.ErrLiveTCPOriginalsUnsupported)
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
			require.ErrorIs(t, s.PrepareLiveTCPOriginals(packetwire.LiveTCPFragmentOriginalsVersion), packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Equal(t, packetwire.OfflineTCPOriginalsVersion, s.OfflineTCPOriginalsVersion())
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, s.LiveFragmentOriginalsVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, s.FragmentOriginalsVersion())
			require.NotEqual(t, id.SessionID, s.Identity().SessionID)
			retain(live)
			require.EqualValues(t, 1, s.Status().LastSequence)
		})
	}
}

func TestPacketSpoolLiveFragmentedTCPProfileIsStickyAcrossReopen(t *testing.T) {
	const liveV2 = packetwire.LiveTCPFragmentOriginalsVersion
	const finiteV2 = packetwire.OfflineTCPFragmentOriginalsVersion
	for _, finiteFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("finite_first=%t", finiteFirst), func(t *testing.T) {
			cfg := epochConfig(t, finiteFirst)
			s := createSpool(t, cfg)
			live := liveTCPSpoolBatch(fragmentedTCPSpoolBatch(t), liveV2)
			_, err := s.Enqueue(live)
			require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
			require.Zero(t, s.Status().LastSequence)
			if finiteFirst {
				require.NoError(t, s.PrepareOfflineTCPOriginals(finiteV2))
			}
			require.NoError(t, s.PrepareLiveTCPOriginals(liveV2))
			if !finiteFirst {
				require.NoError(t, s.PrepareOfflineTCPOriginals(finiteV2))
			}
			require.EqualValues(t, liveTCPFragmentCheckpointVersion, s.state.Version)
			legacy := cloneState(s.state)
			legacy.Version = offlineTCPFragmentCheckpointVersion
			require.False(t, validCheckpointProfile(legacy))
			_, err = s.Enqueue(liveTCPOriginalsSpoolBatch(t))
			require.ErrorContains(t, err, "invalid live TCP SIP original group fields")
			require.Zero(t, s.Status().LastSequence)
			var batches []*data.PacketBatch
			for _, input := range []*data.PacketBatch{live, fragmentedTCPSpoolBatch(t)} {
				retained, err := s.Enqueue(input)
				require.NoError(t, err)
				require.True(t, retained.Stored)
				batches = append(batches, retained.Batch)
			}
			id := s.Identity()
			require.NoError(t, s.SealForRetirement(t.Context(), id, uint64(len(batches))))
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, liveV2, s.LiveTCPOriginalsVersion())
			require.Equal(t, finiteV2, s.OfflineTCPOriginalsVersion())
			require.NoError(t, s.PrepareLiveTCPOriginals(liveV2))
			require.ErrorIs(t, s.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion), packetwire.ErrLiveTCPOriginalsUnsupported)
			recovered, err := s.BatchesAfter(0, len(batches))
			require.NoError(t, err)
			require.Len(t, recovered, len(batches))
			for i, batch := range batches {
				require.True(t, proto.Equal(batch, recovered[i]))
				before, err := packetreceipt.BatchDigest(batch)
				require.NoError(t, err)
				after, err := packetreceipt.BatchDigest(recovered[i])
				require.NoError(t, err)
				require.Equal(t, before, after)
			}
			ack(t, s, uint64(len(batches)))
			require.NoError(t, s.ConfirmRetirement(id))
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next-pass"))
			s = reopenEpochSpool(t, cfg, s)
			require.NotEqual(t, id.SessionID, s.Identity().SessionID)
			retained, err := s.Enqueue(live)
			require.NoError(t, err)
			require.True(t, retained.Stored)
			require.EqualValues(t, 1, retained.Sequence)
		})
	}
}

func TestPacketSpoolLiveFragmentedTCPPreparationRecoversAtomicCheckpoint(t *testing.T) {
	const liveV2 = packetwire.LiveTCPFragmentOriginalsVersion
	const finiteV2 = packetwire.OfflineTCPFragmentOriginalsVersion
	for _, publish := range []bool{false, true} {
		t.Run(fmt.Sprintf("published=%t", publish), func(t *testing.T) {
			cfg := testConfig(t)
			s := createSpool(t, cfg)
			require.NoError(t, s.PrepareOfflineTCPOriginals(finiteV2))
			injected := errors.New("unconfirmed live TCP v2 preparation")
			replace := s.fs.replace
			s.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) {
				require.Equal(t, stateName, name)
				if publish {
					outcome, err := replace(name, raw)
					require.NoError(t, err)
					require.Equal(t, securestore.Committed, outcome)
				}
				return securestore.Uncertain, injected
			}
			err := s.PrepareLiveTCPOriginals(liveV2)
			require.ErrorIs(t, err, injected)
			require.Equal(t, securestore.Uncertain, securestore.OutcomeOf(err))
			require.Zero(t, s.LiveTCPOriginalsVersion())
			require.ErrorIs(t, s.PrepareLiveTCPOriginals(liveV2), ErrUncertain)
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, finiteV2, s.OfflineTCPOriginalsVersion())
			if publish {
				require.Equal(t, liveV2, s.LiveTCPOriginalsVersion())
			} else {
				require.Zero(t, s.LiveTCPOriginalsVersion())
			}
			require.NoError(t, s.PrepareLiveTCPOriginals(liveV2))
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
