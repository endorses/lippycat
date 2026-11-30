//go:build hunter || all

package connection

import (
	"context"
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

func TestRegistrationChecksRawLinkTypeSelectionBeforePublication(t *testing.T) {
	for _, bits := range []uint32{0, 8, 32, 1, 16, 64, math.MaxUint32} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			client.response.RawLinkTypeBits = bits
			err := m.register()
			require.Equal(t, packetwire.FullLinkTypeBits, client.request.RawLinkTypeBits)
			if bits == 0 || bits == 8 || bits == 32 {
				require.NoError(t, err)
				require.Equal(t, bits, m.registration.RawLinkTypeBits)
			} else {
				require.ErrorIs(t, err, packetwire.ErrInvalidLinkTypeBits)
				require.Nil(t, m.registration)
				require.Zero(t, m.filterManager.GetFilterCount())
			}
		})
	}
}

type widthProbeStream struct {
	data.DataService_StreamPacketsClient
	control *data.StreamControl
	headers metadata.MD
	sent    []*data.PacketBatch
}

func (s *widthProbeStream) Send(b *data.PacketBatch) error     { s.sent = append(s.sent, b); return nil }
func (s *widthProbeStream) Recv() (*data.StreamControl, error) { return s.control, nil }
func (s *widthProbeStream) Header() (metadata.MD, error)       { return s.headers, nil }

type widthProbeClient struct {
	data.DataServiceClient
	stream *widthProbeStream
}

func (c *widthProbeClient) StreamPackets(context.Context, ...grpc.CallOption) (data.DataService_StreamPacketsClient, error) {
	return c.stream, nil
}
func TestPacketReadinessConfirmsRegistrationWidthBeforeAdoption(t *testing.T) {
	for _, registration := range []uint32{0, 8, 32} {
		for _, ready := range []uint32{0, 8, 32, 16} {
			t.Run(fmt.Sprintf("%d/%d", registration, ready), func(t *testing.T) {
				m, _ := newLegacyProcessorManager("packets", false)
				m.connCtx = t.Context()
				m.registration = &management.RegistrationResponse{RawLinkTypeBits: registration}
				sink := &widthProbeStream{control: &data.StreamControl{RawLinkTypeBits: ready}}
				m.dataClient = &widthProbeClient{stream: sink}
				err := m.startStreaming()
				registeredBits, _ := packetwire.NormalizeLinkTypeBits(registration)
				readyBits, widthErr := packetwire.NormalizeLinkTypeBits(ready)
				require.Len(t, sink.sent, 1)
				require.Empty(t, sink.sent[0].Packets)
				require.Zero(t, sink.sent[0].Sequence)
				if widthErr != nil || registeredBits != readyBits {
					require.Error(t, err)
					require.Nil(t, m.firstControl)
					return
				}
				require.NoError(t, err)
				require.Equal(t, registeredBits, packetwire.PeerLinkTypeBits(m.stream))
				sink.control = &data.StreamControl{RawLinkTypeBits: 32}
				_, err = m.stream.Recv()
				require.Error(t, err)
			})
		}
	}
}
