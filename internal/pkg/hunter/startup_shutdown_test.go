//go:build all

package hunter

import (
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestLiveShutdownDuringSharedPolicyCaptureStartupDrainsAcknowledgedPackets(t *testing.T) {
	opening, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	f := newReliableVoIPBoundaryFixture(t, func(_ *reliableVoIPBoundaryFixture, _ *grpc.Server, cfg *Config) {
		storeConfig, err := cfg.Packets.SpoolConfig(cfg.HunterID)
		require.NoError(t, err)
		spool, err := packetspool.Open(storeConfig)
		require.NoError(t, err)
		packet := offlineRawPacket(t, 1)
		info := packet.Packet.Metadata()
		_, err = spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{
			Data: packet.Packet.Data(), LinkType: uint32(packet.LinkType), InterfaceName: packet.Interface,
			TimestampNs: info.Timestamp.UnixNano(), CaptureLength: uint32(info.CaptureLength), OriginalLength: uint32(info.Length),
		}}})
		require.NoError(t, err)
		require.NoError(t, spool.Close())

		provider := cfg.CaptureInterfaces
		cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface {
			close(opening)
			<-release
			return provider()
		}
	})
	shutdownTestWait(t, opening)
	f.waitAck(t, 1)
	f.cancel()
	f.h.requestShutdown() // Complete the source-admission fence before releasing the provider.
	unblock()
	err := <-f.done
	f.stopped = true
	require.NoError(t, err)
	require.False(t, f.h.shutdown.Load().coordinator.DrainExpired())
}
