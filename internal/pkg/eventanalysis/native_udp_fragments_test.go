package eventanalysis

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestNativeFileUDPVerifiesGroupBeforeProtocolAdmission(t *testing.T) {
	at := time.Unix(1_700_000_000, 37)
	buffer := gopacket.NewSerializeBuffer()
	queryName := strings.Repeat("x", 50) + ".example"
	dns := &layers.DNS{ID: 91, Questions: []layers.DNSQuestion{{Name: []byte(queryName), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, dns))
	frames := eventfixture.UDPFragmentFrames(t, false, 33, 53, buffer.Bytes())
	filename := filepath.Join(t.TempDir(), "file.pcap")
	f, err := os.Create(filename)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: at.Add(-time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, f.Close())
	var e *pipeline.PacketEnvelope
	require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{filename}, "", capture.CaptureOptions{SourceNodeID: "edge", ReassembleIPFragments: true, RetainFragmentOriginals: true}, func(_ context.Context, input <-chan capture.PacketInfo) error {
		for info := range input {
			if info.Packet != nil {
				require.Nil(t, e)
				e = captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
			}
		}
		return nil
	}))
	require.NotNil(t, e)
	group := e.FragmentOriginals
	require.Equal(t, 2, group.Len())
	r, d, sink := testRuntime(t, 16)
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	observe := func(src Source) (bool, error) {
		accepted, err := r.ObserveEnvelopesAccepted(src, []*pipeline.PacketEnvelope{e})
		require.Len(t, accepted, 1)
		return accepted[0], err
	}
	tag, err := observationscope.NewVLANLayer(0x8100, 99)
	require.NoError(t, err)
	other, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{tag}})
	require.NoError(t, err)
	accepted, err := observe(Source{CheckedEncapsulationScope: other})
	require.ErrorContains(t, err, "selected capture scope or encapsulation")
	require.False(t, accepted)
	progress := e.Source.ObservationTime
	e.Source.ObservationTime = e.CaptureTime
	accepted, err = observe(Source{})
	require.ErrorContains(t, err, "observation progress")
	require.False(t, accepted)
	e.Source.ObservationTime = progress
	var altered []packetview.FragmentRecord
	for i := 0; i < group.Len(); i++ {
		data, link, ci, ordinal, known := group.Record(i)
		altered = append(altered, packetview.FragmentRecord{Data: bytes.Clone(data), LinkType: link, Capture: ci, PhysicalOrdinal: ordinal, TimestampKnown: known})
	}
	altered[0].Data[len(altered[0].Data)-1] ^= 1
	e.FragmentOriginals, err = packetview.NewFragmentOriginals(altered)
	require.NoError(t, err)
	accepted, err = observe(Source{})
	require.ErrorContains(t, err, "verify native file UDP fragments")
	require.False(t, accepted)
	require.Zero(t, r.Stats().Observed)
	require.False(t, r.clocks[clockdomain.Replay].watermarkKnown)

	e.FragmentOriginals = group
	accepted, err = observe(Source{})
	require.NoError(t, err)
	require.True(t, accepted)
	require.EqualValues(t, 1, r.Stats().Observed)
	require.True(t, at.Equal(r.clocks[clockdomain.Replay].watermark))
	r.EOF()
	require.NoError(t, d.Flush(t.Context()))
	var rows, queries int
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, event := range sink.events {
		switch ev := event.(type) {
		case events.DNSEvent:
			queries++
			require.Equal(t, queryName, ev.Query)
			require.True(t, e.CaptureTime.Equal(ev.Envelope().Timestamp))
		case events.ConnEvent:
			rows++
			require.EqualValues(t, 2, ev.OriginPackets)
			require.EqualValues(t, len(buffer.Bytes()), ev.OriginBytes)
		}
	}
	require.Equal(t, 1, rows)
	require.Equal(t, 1, queries)
}
