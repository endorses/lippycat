package capture

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOfflineInterfacesShareBudgetAndReleaseOnEOFOrClose(t *testing.T) {
	ctx := withOfflineInterfaceBudget(context.Background())
	budget := offlineInterfaceBudgetFromContext(ctx)
	open := func(count int) (*offlineCursor, error) {
		f := multidomainFixture{}
		f.section(binary.LittleEndian)
		for range count {
			f.intf(layers.LinkTypeRaw, 0, 0)
		}
		f.packet(6, 0, 100, multidomainUDP(t, layers.LinkTypeRaw, 2000, "budget"))
		file, err := os.Open(multidomainPath(t, f.raw))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, file.Close()) })
		c, err := newOfflineCursor(ctx, pcaptypes.CreateOfflineInterface(file), "", 0)
		if c != nil {
			t.Cleanup(func() { require.NoError(t, c.Close()) })
		}
		return c, err
	}
	// A failed constructor must release the descriptors it admitted before the
	// shared limit was reached, without releasing another cursor's reservations.
	first, err := open(maxOfflineNGInterfaces - 1)
	require.NoError(t, err)
	_, err = open(2)
	require.ErrorContains(t, err, "aggregate interface limit")
	require.Equal(t, maxOfflineNGInterfaces-1, budget.used)
	second, err := open(1)
	require.NoError(t, err)
	require.Equal(t, maxOfflineNGInterfaces, budget.used)
	require.NoError(t, second.Close())
	require.NoError(t, second.Close())
	require.Equal(t, maxOfflineNGInterfaces-1, budget.used)
	_, err = first.Next(ctx)
	require.NoError(t, err)
	_, err = first.Next(ctx)
	require.ErrorIs(t, err, io.EOF)
	require.Zero(t, budget.used)
	_, err = first.Next(ctx)
	require.ErrorIs(t, err, io.EOF)
	replacement, err := open(maxOfflineNGInterfaces)
	require.NoError(t, err)
	require.NoError(t, replacement.Close())
	require.NoError(t, first.Close())
	require.Zero(t, budget.used)
}
