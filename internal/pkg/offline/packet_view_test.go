package offline

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPacketViewSummaryAndCompactStorageOwnRecipe(t *testing.T) {
	_, b, detail, provenance := compactReviewBuilder(t)
	recipe := packetview.Recipe{Version: 1, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	record, err := packetview.NewOriginalRecord(detail.Packet.RawData, layers.LinkTypeEthernet, gopacket.CaptureInfo{CaptureLength: len(detail.Packet.RawData), Length: len(detail.Packet.RawData)}, recipe)
	require.NoError(t, err)
	originalSummary := NewSummary(0, types.PacketDisplay{Original: record})
	display := originalSummary.DisplayFields()
	require.Nil(t, display.Original)
	require.Nil(t, display.RawData)
	require.Equal(t, recipe, *display.ViewRecipe)
	display.ViewRecipe.Steps[0].Kind = packetview.ESPNULL
	require.Equal(t, recipe, *originalSummary.DisplayFields().ViewRecipe)
	detail.Packet.ViewRecipe = &recipe
	require.NoError(t, b.AppendCompact(context.Background(), detail, provenance))
	recipe.Steps[0].Kind = packetview.ESPNULL
	dataset, err := b.Finish(context.Background())
	require.NoError(t, err)
	defer func() { require.NoError(t, dataset.Close()) }()
	got, err := dataset.Detail(context.Background(), Token{Dataset: 17, Revision: CompletedRevision}, 0)
	require.NoError(t, err)
	require.Equal(t, packetview.VXLAN, got.Packet.ViewRecipe.Steps[0].Kind)
	require.Nil(t, got.Packet.Original)
	query, err := AllPackets(context.Background(), dataset, Token{Dataset: 17, Revision: CompletedRevision})
	require.NoError(t, err)
	defer func() { require.NoError(t, query.Close()) }()
	require.NoError(t, IterateRaw(context.Background(), query, func(raw RawRecord) error {
		require.Equal(t, detail.Packet.RawData, raw.RawData)
		return nil
	}))
}
