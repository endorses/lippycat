package capture

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestESPContextBudgetReleasedByDeletion(t *testing.T) {
	now := time.Unix(100, 0)
	clock := func() time.Time { return now }
	budget := &espContextBudget{limit: 2}
	first := newTTLCacheWithClock[espFragmentKey, ipv6FragInfo](time.Minute, clock, budget)
	second := newTTLCacheWithClock[espFragmentKey, ipv6FragInfo](time.Minute, clock, budget)
	spis := newTTLCacheWithClock[espAssociationKey, layers.IPProtocol](time.Minute, clock, budget)
	fragment := espFragmentKey{identifier: 55}
	association := espAssociationKey{spi: 55}

	require.True(t, first.Store(fragment, ipv6FragInfo{spi: 55}))
	require.True(t, second.Store(fragment, ipv6FragInfo{spi: 56}))
	require.False(t, spis.Store(association, layers.IPProtocolUDP))
	first.Delete(fragment)
	_, present := first.Load(fragment)
	require.False(t, present)
	other, present := second.Load(fragment)
	require.True(t, present)
	require.EqualValues(t, 56, other.spi)
	require.EqualValues(t, 1, budget.used.Load())
	first.Delete(fragment)
	require.EqualValues(t, 1, budget.used.Load())
	require.True(t, first.Store(fragment, ipv6FragInfo{spi: 55}))
	require.False(t, spis.Store(association, layers.IPProtocolUDP))

	now = now.Add(time.Minute)
	first.Delete(fragment)
	require.Zero(t, first.Sweep(), "sweeping an already deleted entry cannot release it again")
	require.EqualValues(t, 1, budget.used.Load())
	require.True(t, spis.Store(association, layers.IPProtocolUDP))
	second.Clear()
	spis.Clear()
	require.Zero(t, budget.used.Load())
}

func TestESPContextBudgetSharedAcrossLiveDomains(t *testing.T) {
	now := time.Unix(100, 0)
	states := newCaptureDomainStates(
		[]pcaptypes.PcapInterface{&mockPcapInterface{name: "other"}},
		scopedTestInstaller{}, NewIPv4Defragmenter(), NewIPv6Defragmenter(), func() time.Time { return now },
	)
	for _, state := range states {
		t.Cleanup(state.ipv4.Close)
		t.Cleanup(state.ipv6.Close)
	}
	budget := states[0].espBudget
	require.Same(t, budget, states[1].espBudget)
	budget.limit = 2
	first, second := espAssociationKey{spi: 1}, espAssociationKey{spi: 2}
	fragment := espFragmentKey{identifier: 55}
	require.True(t, states[0].esp.Store(first, layers.IPProtocolUDP))
	require.True(t, states[1].fragments.Store(fragment, ipv6FragInfo{spi: 55}))
	require.False(t, states[1].esp.Store(second, layers.IPProtocolTCP))
	require.True(t, budget.refused.Load())
	require.True(t, states[0].esp.Store(first, layers.IPProtocolUDP), "updating an admitted key needs no extra slot")
	require.EqualValues(t, 2, budget.used.Load())

	now = now.Add(30 * time.Second)
	require.Equal(t, 1, states[1].fragments.Sweep())
	require.True(t, states[1].esp.Store(second, layers.IPProtocolTCP))
	firstProtocol, ok := states[0].esp.Load(first)
	require.True(t, ok)
	require.Equal(t, layers.IPProtocolUDP, firstProtocol)
	states[0].esp.Clear()
	states[1].esp.Clear()
	states[1].fragments.Clear()
	require.Zero(t, budget.used.Load())
}

func TestOfflineESPBudgetRefusesSecondCursorBeforeOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "esp.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	wire := buildESPNullIPv6Packet(42, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a@example.test SIP/2.0\r\n")), 6, 2, 12)
	require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), Length: len(wire), CaptureLength: len(wire)}, wire))
	require.NoError(t, file.Close())
	ctx, err := withOfflineFragmentPools(WithOfflineESPConfig(t.Context(), OfflineESPConfig{Enabled: true, ICVSize: 12}))
	require.NoError(t, err)
	budget := ctx.Value(offlineESPContextBudgetKey{}).(*espContextBudget)
	budget.limit = 1
	one, err := newOfflineCursor(ctx, pcaptypes.CreateOfflinePathInterface(path), "", 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, one.Close()) })
	two, err := newOfflineCursor(ctx, pcaptypes.CreateOfflinePathInterface(path), "", 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, two.Close()) })

	info, err := one.Next(ctx)
	require.NoError(t, err)
	require.NotNil(t, info.Packet.Layer(layers.LayerTypeTCP))
	require.EqualValues(t, 1, budget.used.Load())
	info, err = two.Next(ctx)
	require.ErrorContains(t, err, "ESP state limit exceeded (1 entries across this pass)")
	require.Nil(t, info.Packet)
	require.EqualValues(t, 1, budget.used.Load())
}

func TestESPContextBudgetReleasedByReplayCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	ctx, err := withOfflineFragmentPools(t.Context())
	require.NoError(t, err)
	budget := ctx.Value(offlineESPContextBudgetKey{}).(*espContextBudget)
	budget.limit = 1

	first, err := newOfflineCursor(ctx, pcaptypes.CreateOfflinePathInterface(path), "", 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })
	second, err := newOfflineCursor(ctx, pcaptypes.CreateOfflinePathInterface(path), "", 1)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	spi, fragment := espAssociationKey{spi: 42}, espFragmentKey{identifier: 42}
	require.True(t, first.spiCache.Store(spi, layers.IPProtocolUDP))
	require.False(t, second.fragCache.Store(fragment, ipv6FragInfo{spi: 42}))
	first.resetESPCaches() // PCAPNG section boundary
	require.True(t, second.fragCache.Store(fragment, ipv6FragInfo{spi: 42}))
	require.False(t, first.spiCache.Store(spi, layers.IPProtocolUDP))
	require.NoError(t, second.Close())
	require.True(t, first.spiCache.Store(spi, layers.IPProtocolUDP))
	require.NoError(t, first.Close())
	require.Zero(t, budget.used.Load())
}
