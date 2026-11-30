package dns

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestDNSFinitePublicationPinsOrderedOriginalUntilSelectionResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, provider, feed := newPacketTestOwner(t)
		p.SetFinitePublication(true)
		at := time.Unix(100, 0)
		first, second := nativeDNSFrame(t, false, 7), nativeDNSFrame(t, false, 9)
		firstPacket := nativeDNSPacket(t, false, 101, false, first, at)
		secondPacket := nativeDNSPacket(t, false, 101+uint32(len(first)), false, second, at)
		resume := make(chan struct{})
		type publication struct {
			data        []byte
			transaction uint32
		}
		publications := make(chan publication, 2)
		provider.detached = func(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
			defer release()
			if !guard() {
				return ErrPacketSelectionRejected
			}
			transaction := metadata.GetDns().GetTransactionId()
			publications <- publication{bytes.Clone(info.Packet.Data()), transaction}
			if transaction == 7 {
				select {
				case <-resume:
				case <-ctx.Done():
					return ctx.Err()
				}
				return ErrPacketSelectionRejected
			}
			return nil
		}
		feed(nativeDNSPacket(t, false, 100, true, nil, at))
		feed(firstPacket)
		feed(secondPacket)
		require.Empty(t, publications)
		require.Empty(t, provider.packets)
		done := make(chan error, 1)
		go func() { done <- p.FinishCapture(t.Context()) }()
		synctest.Wait()
		require.Len(t, publications, 1, "the next original must wait for selection settlement")
		selected := <-publications
		require.Equal(t, firstPacket.Data(), selected.data)
		require.EqualValues(t, 7, selected.transaction)
		require.Empty(t, done)
		stats := p.Stats()
		require.Equal(t, 2, stats.RetainedPackets)
		require.Positive(t, stats.RetainedBytes)
		require.Zero(t, stats.ForwardedPackets)

		close(resume)
		require.NoError(t, <-done)
		require.Len(t, publications, 1)
		selected = <-publications
		require.Equal(t, secondPacket.Data(), selected.data)
		require.EqualValues(t, 9, selected.transaction)
		stats = p.Stats()
		require.EqualValues(t, 1, stats.ForwardedPackets)
		require.Zero(t, stats.LostPackets)
		require.Zero(t, stats.RetainedPackets)
		require.Zero(t, stats.RetainedBytes)
	})
}
