//go:build tui || all

package tui

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type fragmentExportRecord struct {
	data []byte
	info gopacket.CaptureInfo
}

func readFragmentExport(t *testing.T, path string) []fragmentExportRecord {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeRaw, reader.LinkType())
	var records []fragmentExportRecord
	for {
		data, ci, err := reader.ReadPacketData()
		if err == io.EOF {
			return records
		}
		require.NoError(t, err)
		records = append(records, fragmentExportRecord{data, ci})
	}
}

func TestOfflineWatchExportsPhysicalFragmentsForSelectedDatagrams(t *testing.T) {
	path := consumerFragmentFile(t, false)
	source := readFragmentExport(t, path)
	require.Len(t, source, 7)
	ctx := t.Context()
	cfg := OfflineAnalysisConfig{Inputs: []string{path}, BackingPolicy: offline.BackingSource, EventCapacity: 8}
	owner, completed, err := indexOfflineProgressiveDataset(ctx, testOfflineStorage(t), 809, cfg, nil, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, owner.Close()) }()
	for _, dataset := range []offline.Dataset{owner.Dataset, completed.Dataset} {
		require.EqualValues(t, 3, dataset.Count(), "two reconstructed UDP datagrams and an ordinary datagram")
		token := offline.Token{Dataset: dataset.Generation(), Revision: dataset.Revision(), Query: 2}
		// Filtered export includes one completed IPv4 datagram and a normal
		// row. Marked export selects the IPv6 datagram outside that filter.
		filter, err := offline.NewExpression(offline.ExpressionSpec{Op: "equal", Fields: []string{"srcip"}, Text: "192.0.2.1"})
		require.NoError(t, err)
		q, err := dataset.Query(ctx, offline.QuerySpec{Token: token, Expression: filter})
		require.NoError(t, err)
		pin, err := offline.PinQuery(q)
		require.NoError(t, err)
		func() {
			defer func() { require.NoError(t, q.Close()) }()
			defer func() { require.NoError(t, pin.Close()) }()
			for id := offline.PacketID(0); id < 2; id++ {
				detail, err := dataset.Detail(ctx, token, id)
				require.NoError(t, err)
				packet := gopacket.NewPacket(detail.Packet.RawData, detail.Packet.LinkType, gopacket.Default)
				require.NotNil(t, packet.Layer(layers.LayerTypeUDP), "detail still decodes the full reassembled packet")
				require.Equal(t, []byte("bounded-payload!"), packet.TransportLayer().LayerPayload())
			}
			marked := func(ctx context.Context, visit func(offline.RawRecord) error) error {
				return pin.IterateSelectedCaptureRecords(ctx, []offline.PacketID{1}, visit)
			}
			for _, tc := range []struct {
				name    string
				iterate offlineRawIterator
				want    []fragmentExportRecord
			}{
				{"filtered", pin.IterateCaptureRecords, []fragmentExportRecord{source[2], source[3], source[6]}},
				{"marked", marked, source[4:6]},
			} {
				export := filepath.Join(t.TempDir(), tc.name+".pcap")
				count, err := exportOfflinePCAP(ctx, export, tc.iterate)
				require.NoError(t, err)
				require.EqualValues(t, len(tc.want), count)
				require.Equal(t, tc.want, readFragmentExport(t, export))
			}
		}()
	}
	// The reconstructed payload remains in owned derived storage. Export must
	// still consult the physical source, including for marked rows.
	q, err := offline.AllPackets(ctx, completed.Dataset, offline.Token{Dataset: completed.Dataset.Generation(), Revision: completed.Dataset.Revision(), Query: 3})
	require.NoError(t, err)
	defer func() { require.NoError(t, q.Close()) }()
	pin, err := offline.PinQuery(q)
	require.NoError(t, err)
	defer func() { require.NoError(t, pin.Close()) }()
	require.NoError(t, os.WriteFile(path, []byte("replaced source"), 0600))
	export := filepath.Join(t.TempDir(), "existing.pcap")
	require.NoError(t, os.WriteFile(export, []byte("previous export"), 0600))
	_, err = exportOfflinePCAP(ctx, export, func(ctx context.Context, visit func(offline.RawRecord) error) error {
		return pin.IterateSelectedCaptureRecords(ctx, []offline.PacketID{0}, visit)
	})
	require.ErrorIs(t, err, offline.ErrSourceChanged)
	unchanged, err := os.ReadFile(export)
	require.NoError(t, err)
	require.Equal(t, "previous export", string(unchanged))
}

func TestOfflineWatchFragmentMissingTimestampKeepsExistingExport(t *testing.T) {
	source := readFragmentExport(t, consumerFragmentFile(t, false))
	records := source[2:4]
	path := filepath.Join(t.TempDir(), "missing-time.pcapng")
	f, err := os.Create(path)
	require.NoError(t, err)
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeRaw)
	require.NoError(t, err)
	// Establish a physical high-water timestamp before the untimed fragment.
	ordinary := source[6]
	ordinary.info.Timestamp = records[0].info.Timestamp
	require.NoError(t, w.WritePacket(ordinary.info, ordinary.data))
	require.NoError(t, w.Flush())
	// PCAPNG Simple Packet Blocks carry no timestamp. The completing
	// fragment has an ordinary timestamp, so its detail is representable.
	first := records[0]
	padded := (len(first.data) + 3) &^ 3
	block := make([]byte, 16+padded)
	binary.LittleEndian.PutUint32(block, 3)
	binary.LittleEndian.PutUint32(block[4:], uint32(len(block)))
	binary.LittleEndian.PutUint32(block[8:], uint32(first.info.Length))
	copy(block[12:], first.data)
	binary.LittleEndian.PutUint32(block[len(block)-4:], uint32(len(block)))
	_, err = f.Write(block)
	require.NoError(t, err)
	require.NoError(t, w.WritePacket(records[1].info, records[1].data))
	require.NoError(t, w.Flush())
	require.NoError(t, f.Close())

	ctx := t.Context()
	owner, completed, err := indexOfflineProgressiveDataset(ctx, testOfflineStorage(t), 811, OfflineAnalysisConfig{Inputs: []string{path}, EventCapacity: 8}, nil, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, owner.Close()) }()
	d := completed.Dataset
	require.EqualValues(t, 2, d.Count())
	token := offline.Token{Dataset: d.Generation(), Revision: d.Revision(), Query: 1}
	detail, err := d.Detail(ctx, token, 1)
	require.NoError(t, err)
	require.True(t, detail.Packet.Timestamp.Equal(records[1].info.Timestamp))
	q, err := offline.AllPackets(ctx, d, token)
	require.NoError(t, err)
	defer func() { require.NoError(t, q.Close()) }()
	pin, err := offline.PinQuery(q)
	require.NoError(t, err)
	defer func() { require.NoError(t, pin.Close()) }()
	out := filepath.Join(t.TempDir(), "existing.pcap")
	require.NoError(t, os.WriteFile(out, []byte("previous export"), 0600))
	_, err = exportOfflinePCAP(ctx, out, pin.IterateCaptureRecords)
	require.ErrorContains(t, err, "has no capture timestamp")
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, "previous export", string(got))
}

func TestOfflineWatchSaveReportsPhysicalPacketCount(t *testing.T) {
	m, open := offlineLifecycleModel(t)
	open.Config.Inputs = []string{consumerFragmentFile(t, false)}
	m, cmd := m.openOffline(open)
	result := offlineWorker(t, cmd)().(offlineOpenCompleteMsg)
	require.NoError(t, result.err)
	m, _ = m.completeOffline(result)
	require.EqualValues(t, 3, m.offlineDataset().Count())
	path := filepath.Join(t.TempDir(), "all.pcap")
	m.startOfflineExport(path)
	require.NotNil(t, m.offlineExport)
	<-m.offlineExport.done
	require.NoError(t, m.offlineExport.result.Error)
	require.EqualValues(t, 5, m.offlineExport.result.PacketsSaved)
	require.Len(t, readFragmentExport(t, path), 5)
}
