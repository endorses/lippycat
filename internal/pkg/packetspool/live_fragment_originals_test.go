package packetspool

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func liveFragmentSpoolBatch(t *testing.T) *data.PacketBatch {
	t.Helper()
	batch := fragmentSpoolBatch(t)
	packet := batch.Packets[0]
	packet.LiveFragmentOriginals = &data.LiveFragmentOriginals{
		Version:          packetwire.LiveFragmentOriginalsVersion,
		CaptureEpoch:     "live-capture",
		PolicyGeneration: 7,
		OriginalLinkType: packet.LinkType,
		Records:          packet.OfflineFragmentOriginals.Records,
	}
	packet.InterfaceName = "eth0"
	packet.OfflineProvenance, packet.OfflineFragmentOriginals = nil, nil
	return batch
}

func TestPacketSpoolLiveProfilePreservesMixedBacklogAndFormat(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%t", encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			id := s.Identity()
			var accepted []*data.PacketBatch
			retain := func(batch *data.PacketBatch) {
				t.Helper()
				result, err := s.Enqueue(batch)
				require.NoError(t, err)
				require.True(t, result.Stored)
				accepted = append(accepted, result.Batch)
			}
			retain(packet("legacy pending"))
			file := fragmentSpoolBatch(t)
			if encrypted {
				require.NoError(t, s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
				retain(file)
			}
			before := cloneState(s.state)
			live := liveFragmentSpoolBatch(t)
			refused, err := s.Enqueue(live)
			require.ErrorIs(t, err, packetwire.ErrLiveFragmentOriginalsUnsupported)
			require.Equal(t, Result{}, refused)
			require.Equal(t, before, s.state)
			require.NoError(t, s.PrepareLiveFragmentOriginals(0))
			require.ErrorIs(t, s.PrepareLiveFragmentOriginals(2), packetwire.ErrLiveFragmentOriginalsUnsupported)
			require.NoError(t, s.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion))
			require.Equal(t, before.Records, s.state.Records)
			require.Equal(t, id, s.Identity())
			require.EqualValues(t, liveFragmentCheckpointVersion, s.state.Version)
			require.ErrorIs(t, s.PrepareLiveFragmentOriginals(0), packetwire.ErrLiveFragmentOriginalsUnsupported)
			retain(live)
			if !encrypted {
				require.Zero(t, s.OfflineProvenanceVersion())
				require.Zero(t, s.FragmentOriginalsVersion())
				require.NoError(t, s.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion))
				require.EqualValues(t, liveFragmentCheckpointVersion, s.state.Version)
				require.NoError(t, s.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion))
				retain(file)
			}
			require.EqualValues(t, liveFragmentCheckpointVersion, s.state.Version)

			last := uint64(len(accepted))
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			blocked := s.Status().DestinationAccess
			require.NoError(t, s.SealForRetirement(t.Context(), id, last))
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, blocked, s.Status().DestinationAccess)
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, s.LiveFragmentOriginalsVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, s.FragmentOriginalsVersion())
			require.Equal(t, packetwire.OfflineProvenanceVersion, s.OfflineProvenanceVersion())
			require.NoError(t, s.EnableDestinationAfterAuthentication(id, blocked))
			pending, err := s.BatchesAfter(0, len(accepted))
			require.NoError(t, err)
			require.Len(t, pending, len(accepted))
			for i, old := range accepted {
				require.True(t, proto.Equal(old, pending[i]))
				want, err := packetreceipt.BatchDigest(old)
				require.NoError(t, err)
				got, err := packetreceipt.BatchDigest(pending[i])
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
			ack(t, s, last)
			require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "new-file-pass"), ErrRetirementPending)
			require.NoError(t, s.ConfirmRetirement(id))
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "new-file-pass"))
			s = reopenEpochSpool(t, cfg, s)
			require.EqualValues(t, liveFragmentCheckpointVersion, s.state.Version)
			require.Equal(t, packetwire.LiveFragmentOriginalsVersion, s.LiveFragmentOriginalsVersion())
			require.Equal(t, packetwire.FragmentOriginalsVersion, s.FragmentOriginalsVersion())
			require.NotEqual(t, id.SessionID, s.Identity().SessionID)
			retain(file)
			require.EqualValues(t, 1, s.Status().LastSequence)
		})
	}
}
