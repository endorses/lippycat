//go:build hunter || all

package packetforwarding

import (
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
)

func TestReliableRawWidthReadinessAndChanges(t *testing.T) {
	for _, bits := range []uint32{0, 8, 32, 1, 16, 64, math.MaxUint32} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			id := &data.RawPacketIdentity{SourceId: "hunter"}
			wire := &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, RawLinkTypeBits: bits, Control: &data.StreamControl{}}}
			stream := &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, identity: id}
			ctrl, err := stream.Recv()
			if bits != 0 && bits != 8 && bits != 32 {
				require.ErrorIs(t, err, packetwire.ErrInvalidLinkTypeBits)
				require.False(t, stream.ready)
				return
			}
			require.NoError(t, err)
			require.Equal(t, bits, ctrl.RawLinkTypeBits)
			normalized, _ := packetwire.NormalizeLinkTypeBits(bits)
			require.Equal(t, normalized, stream.RawLinkTypeBits())
			wire.control.RawLinkTypeBits = 0
			_, err = stream.Recv()
			require.NoError(t, err)
			wire.control.RawLinkTypeBits = 32
			_, err = stream.Recv()
			require.Error(t, err)
			require.Equal(t, normalized, stream.RawLinkTypeBits())
		})
	}
	for name, control := range map[string]*data.StreamControl{
		"nested width cannot negotiate":         {RawLinkTypeBits: 32},
		"nested TCP originals cannot negotiate": {OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion},
	} {
		t.Run(name, func(t *testing.T) {
			id := &data.RawPacketIdentity{SourceId: "hunter"}
			wire := &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, Control: control}}
			stream := &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, identity: id}
			_, err := stream.Recv()
			require.Error(t, err)
			require.False(t, stream.ready)
		})
	}
}
