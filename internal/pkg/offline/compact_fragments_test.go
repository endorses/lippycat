package offline

import (
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/stretchr/testify/require"
)

func compactFragmentFixture(t *testing.T) (*Builder, Detail, PacketProvenance, PacketProvenance) {
	t.Helper()
	_, b, detail, base := compactReviewBuilder(t)
	reg := b.d.compact.registry
	raw := detail.Packet.RawData
	loc, err := reg.AppendDerived(t.Context(), 0, raw)
	require.NoError(t, err)
	group := func(start int) PacketProvenance {
		p := base
		p.Derived, p.Locator = true, loc
		members := make([]FragmentContributor, 0, 2)
		for i := start; i < start+2; i++ {
			record, err := reg.Locator(base.Locator.BackingID, int64(2*i), raw[2*i:2*i+2])
			require.NoError(t, err)
			p.OriginalCapture.CaptureLength, p.OriginalCapture.Length = 2, 7
			p.PhysicalOrdinal = uint64(i)
			members = append(members, FragmentContributor{record, p.OriginalCapture, p.OriginalLinkType, p.PhysicalOrdinal, p.Context})
		}
		p.Contributors, err = StoreFragmentContributors(t.Context(), reg, 0, members)
		require.NoError(t, err)
		return p
	}
	return b, detail, group(0), group(2)
}

func TestCompactBuilderChecksFragmentProvenance(t *testing.T) {
	for _, kind := range []string{"ordinary", "provenance_recipe", "original_locator", "packet_recipe", "packet_original", "other_group", "context", "original_link", "capture_length", "wire_length"} {
		t.Run(kind, func(t *testing.T) {
			b, detail, p, other := compactFragmentFixture(t)
			require.NoError(t, b.AppendCompact(t.Context(), detail, p))
			recipe := packetview.Recipe{Version: packetview.Version}
			switch kind {
			case "ordinary":
				other.Derived = false
			case "provenance_recipe":
				other.ViewRecipe = &recipe
			case "original_locator":
				other.OriginalLocator = p.Locator
			case "packet_recipe":
				detail.Packet.ViewRecipe = &recipe
			case "packet_original":
				o, err := packetview.NewOriginalRecord(detail.Packet.RawData, detail.Packet.LinkType, p.EffectiveCapture, recipe)
				require.NoError(t, err)
				detail.Packet.Original = o
			case "other_group":
				other.Contributors = p.Contributors
			case "context":
				other.Context.TimestampMissing = !other.Context.TimestampMissing
			case "original_link":
				other.OriginalLinkType++
			case "capture_length":
				other.OriginalCapture.CaptureLength++
			case "wire_length":
				other.OriginalCapture.Length++
			}
			require.ErrorIs(t, b.AppendCompact(t.Context(), detail, other), errCompactContributorProvenance)
		})
	}
}

func TestCompactAmendmentChecksFragmentProvenance(t *testing.T) {
	b, detail, group, _ := compactFragmentFixture(t)
	require.NoError(t, b.AppendCompact(t.Context(), detail, group))
	require.NoError(t, b.UpdateDetail(t.Context(), 0, func(d *Detail) error { d.Packet.Info = "reassembled"; return nil }))
	err := b.UpdateDetail(t.Context(), 0, func(d *Detail) error {
		d.Packet.ViewRecipe = &packetview.Recipe{Version: packetview.Version}
		return nil
	})
	require.ErrorIs(t, err, errCompactContributorProvenance)
}

func TestCompactDecoderChecksFragmentProvenance(t *testing.T) {
	loc := Locator{BackingID: 1, Length: 2}
	for _, recipe := range []*packetview.Recipe{nil, {Version: packetview.Version}} {
		row := compactRow{Contributors: &loc, Derived: recipe != nil, ViewRecipe: recipe}
		// Simulate incompatible persisted values without using the guarded row encoder.
		e := compactEncoder{encoder: encoder{max: 1 << 16, data: make([]byte, 0, 512)}}
		require.NoError(t, e.value(reflect.ValueOf(row)))
		var decoded compactRow
		require.ErrorIs(t, decodeCompactValue(e.data, &decoded, 1<<16), errCompactContributorProvenance)
	}
	// Column-wise query and export must catch the invalid combination even
	// when they otherwise skip the recipe column.
	b, detail, group, _ := compactFragmentFixture(t)
	require.NoError(t, b.AppendCompact(t.Context(), detail, group))
	require.NoError(t, b.flushCompact())
	refs, err := b.d.compactOffsets(0)
	require.NoError(t, err)
	block := make([]byte, refs[1])
	_, err = b.d.summaries.ReadAt(block, int64(refs[0]))
	require.NoError(t, err)
	require.Zero(t, binary.LittleEndian.Uint16(block[22:]), "single fixture row is uncompressed")
	for _, col := range []int{compactDerivedColumn, compactRecipeColumn} {
		altered := append([]byte(nil), block...)
		field := compactBlockField(altered, 0, col, compactRowWires[col], compactRowWidths[col])
		field[0] ^= 1
		digest := sha256.Sum256(altered[compactBlockHeaderBytes:])
		copy(altered[40:], digest[:])
		require.ErrorIs(t, validateCompactBlockPayload(altered, compactRowWires, compactRowWidths), errCompactContributorProvenance)
	}
}
