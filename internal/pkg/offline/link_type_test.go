package offline

import (
	"bytes"
	"context"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestLinkTypeOracleAndCompactWidthsDoNotAlias(t *testing.T) {
	require.Equal(t, reflect.Uint32, physicalLinkType.Kind())
	for _, link := range []layers.LinkType{20, 276, 65535} {
		detail := Detail{ID: 1, Packet: types.PacketDisplay{LinkType: link}}
		var frame bytes.Buffer
		_, err := writeRecord(&frame, recordKindDetail, detail.ID, detail, 1<<20)
		require.NoError(t, err)
		var decoded Detail
		_, err = readRecordAt(bytes.NewReader(frame.Bytes()), 0, recordKindDetail, detail.ID, 1<<20, &decoded)
		require.NoError(t, err)
		require.Equal(t, link, decoded.Packet.LinkType)

		row := compactRow{LinkType: link, OriginalLink: uint32(link), Context: CaptureContext{LinkType: uint32(link)}}
		fields, err := encodeCompactFields(row, 1<<20)
		require.NoError(t, err)
		hot, err := encodeCompactRow(&row, 1<<20, 0)
		require.NoError(t, err)
		require.Equal(t, bytes.Join(fields, nil), hot)
		for column, name := range compactFieldNames[reflect.TypeOf(row)] {
			if name == "LinkType" || name == "OriginalLink" {
				require.Len(t, fields[column], 4)
				require.Equal(t, uint32(link), binary.LittleEndian.Uint32(fields[column]))
				require.Equal(t, byte(3), compactRowWires[column+2])
				require.Equal(t, 4, compactRowWidths[column+2])
			}
		}
		var compactDecoded compactRow
		require.NoError(t, decodeCompactValue(hot, &compactDecoded, 1<<20))
		require.Equal(t, row, compactDecoded)
	}
	invalid := layers.LinkType(65536)
	var frame bytes.Buffer
	_, err := writeRecord(&frame, recordKindDetail, 0, Detail{Packet: types.PacketDisplay{LinkType: invalid}}, 1<<20)
	require.ErrorContains(t, err, "physical link type")
	require.Empty(t, frame.Bytes(), "invalid physical codes must fail before record publication")
	_, err = encodeCompactRow(&compactRow{LinkType: invalid}, 1<<20, 0)
	require.ErrorContains(t, err, "physical link type")
	for _, row := range []compactRow{{LinkType: invalid}, {OriginalLink: uint32(invalid)}, {Context: CaptureContext{LinkType: uint32(invalid)}}} {
		_, err = encodeCompactFields(row, 1<<20)
		require.ErrorContains(t, err, "physical link type")
		_, err = encodeCompactRow(&row, 1<<20, 0)
		require.ErrorContains(t, err, "physical link type")
	}
	var encoded [4]byte
	binary.LittleEndian.PutUint32(encoded[:], uint32(invalid))
	var decoded layers.LinkType
	require.ErrorContains(t, decodeCompactValue(encoded[:], &decoded, 4096), "physical link type")
	var oracleEncoded [8]byte
	binary.LittleEndian.PutUint64(oracleEncoded[:], uint64(invalid))
	oracle := decoder{data: oracleEncoded[:], max: 4096}
	decoded = 20
	require.ErrorContains(t, oracle.value(reflect.ValueOf(&decoded).Elem()), "physical link type")
	require.EqualValues(t, 20, decoded, "an out-of-range oracle value must fail before assignment")
}

func TestCompactWideOriginalAndEffectiveLinkTypesSurviveColumnsAndRawScan(t *testing.T) {
	ctx := context.Background()
	_, b, detail, provenance := compactReviewBuilder(t)
	links := [][2]layers.LinkType{{276, 20}, {20, 276}, {276, 276}, {65535, 65535}}
	for i, pair := range links {
		detail.Source.Sequence = uint64(i)
		detail.Packet.LinkType = pair[1]
		provenance.OriginalLinkType, provenance.EffectiveLinkType = pair[0], pair[1]
		provenance.Context.LinkType = uint32(pair[0])
		require.NoError(t, b.AppendCompact(ctx, detail, provenance))
	}
	dataset, err := b.Finish(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, dataset.Close()) })
	disk := dataset.(*diskDataset)
	for i, pair := range links {
		row, _, held, err := disk.readCompactRow(ctx, PacketID(i), false)
		require.NoError(t, err)
		require.Equal(t, uint32(pair[0]), row.OriginalLink)
		require.Equal(t, uint32(pair[0]), row.Context.LinkType)
		require.Equal(t, pair[1], row.LinkType)
		disk.storage.releaseMemory(held)
	}
	query, err := AllPackets(ctx, dataset, Token{Revision: CompletedRevision, Dataset: disk.generation, Query: 1})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, query.Close()) })
	seen := 0
	require.NoError(t, IterateRaw(ctx, query, func(record RawRecord) error {
		require.Equal(t, links[seen][1], record.LinkType)
		seen++
		return nil
	}))
	require.Len(t, links, seen)
	page, err := query.Page(ctx, PageRequest{Token: query.Token(), Limit: uint32(len(links)), MaxBytes: 64 << 10})
	require.NoError(t, err)
	defer func() { require.NoError(t, page.Close()) }()
	for i, row := range page.Rows {
		require.Equal(t, links[i][1], row.DisplayFields().LinkType)
	}
}

func TestCompactRejectsOutOfRangeOriginalAndEffectiveLinkTypes(t *testing.T) {
	for _, field := range []string{"context", "original", "effective"} {
		t.Run(field, func(t *testing.T) {
			_, b, detail, provenance := compactReviewBuilder(t)
			switch field {
			case "context":
				provenance.Context.LinkType = 65536
			case "original":
				provenance.OriginalLinkType = 65536
			case "effective":
				detail.Packet.LinkType = 65536
			}
			require.ErrorContains(t, b.AppendCompact(context.Background(), detail, provenance), "decoding context")
		})
	}
}
