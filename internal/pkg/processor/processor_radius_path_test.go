//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestPreparedRADIUSFileAssociationChecksOriginalTunnelPath(t *testing.T) {
	for _, different := range []bool{false, true} {
		t.Run(map[bool]string{false: "same", true: "cross_VNI"}[different], func(t *testing.T) {
			p := newRadiusFileProcessor(t)
			at := time.Unix(100, 0)
			request, packets := radiusFileBatch(t, 0, at, &at, false, "recipe", "file-epoch", "reader")
			require.NoError(t, p.normalizeRADIUSBatch(request, packets))
			next := at.Add(time.Second)
			reply, replies := radiusFileBatch(t, 1, next, &next, false, "recipe", "file-epoch", "reader")
			if different {
				replies[0].Data[48] = 8
				var err error
				reply, err = source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{HunterId: "edge", ProducerSessionId: "transport-session", CaptureEpoch: "transport-epoch", Sequence: 2, Packets: replies})
				require.NoError(t, err)
				reply.DetectionOwner = "reader"
			}
			require.NoError(t, p.normalizeRADIUSBatch(reply, replies))
			want := radius.AssociationUnique
			if different {
				want = radius.AssociationMissing
			}
			require.Equal(t, want, reply.Envelopes[0].RADIUS.Association.Status)
			event, ok := events.RADIUSFromObservation(events.Envelope{}, reply.Envelopes[0].RADIUS)
			require.True(t, ok)
			require.Equal(t, string(want), event.Association, "canonical receiver projects the native association rather than rebuilding it")
			if different {
				require.Equal(t, radius.IdentityString(radius.Identity{}), event.RequestInstanceID)
			} else {
				require.Equal(t, radius.IdentityString(request.Envelopes[0].RADIUS.Association.RequestInstanceID), event.RequestInstanceID)
			}

		})
	}
}
