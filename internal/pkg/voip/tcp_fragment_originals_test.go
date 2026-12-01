package voip

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestFiniteFragmentTCPOriginalChecksProofAndAccountsPhysicalBytes(t *testing.T) {
	payload := bytes.Repeat([]byte{0xaa}, 80)
	frames := eventfixture.TCPFragmentFrames(t, false, 24, 321, payload)
	fragments, _ := replayFragmentTCPFixture(t, frames, []byte("complete segment"))
	physicalBytes := uint64(len(frames[0]) + len(frames[1]))
	owner := sipretention.New(physicalBytes-1, 0)
	marker, release, err := RetainFiniteFragmentTCPOriginal(fragments, owner)
	require.ErrorIs(t, err, sipretention.ErrPayloadFull)
	require.Nil(t, marker)
	require.Nil(t, release)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)

	owner = sipretention.New(physicalBytes, 0)
	marker, release, err = RetainTCPOriginal(fragments, owner)
	require.NoError(t, err)
	require.Nil(t, marker)
	require.Nil(t, release)

	marker, release, err = RetainFiniteFragmentTCPOriginal(fragments, owner)
	require.NoError(t, err)
	require.NotNil(t, release)
	t.Cleanup(release)
	retained := marker.(*tcpOriginalMarker)
	require.EqualValues(t, 321, retained.sequence)
	require.Equal(t, len(payload), retained.payload)
	require.Len(t, retained.fragments, 2)
	require.Equal(t, physicalBytes, owner.Snapshot().PayloadBytes)
	require.Positive(t, owner.Snapshot().MetadataBytes)
	release()
	release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)

	altered := bytes.Clone(fragments.Packet.Data())
	altered[len(altered)-1] ^= 0x80
	fragments.Packet = gopacket.NewPacket(altered, fragments.LinkType, gopacket.Default)
	fragments.Packet.Metadata().CaptureInfo = fragments.Provenance.EffectiveCapture
	marker, release, err = RetainFiniteFragmentTCPOriginal(fragments, owner)
	require.NoError(t, err)
	require.Nil(t, marker)
	require.Nil(t, release)
	require.Zero(t, owner.Snapshot().PayloadBytes)
}

func TestFiniteFragmentTCPOriginalsRejectDuplicatePhysicalOrdinals(t *testing.T) {
	payload, tail := bytes.Repeat([]byte{0xaa}, 80), []byte("complete segment")
	pair := eventfixture.TCPFragmentFrames(t, false, 24, 321, payload)
	fragments, whole := replayFragmentTCPFixture(t, pair, tail)
	owner := sipretention.New(0, 0)
	first, releaseFirst, err := RetainFiniteFragmentTCPOriginal(fragments, owner)
	require.NoError(t, err)
	require.NotNil(t, releaseFirst)
	t.Cleanup(releaseFirst)
	last, releaseLast, err := RetainTCPOriginal(whole, owner)
	require.NoError(t, err)
	require.NotNil(t, releaseLast)
	t.Cleanup(releaseLast)

	factory := &sipStreamFactory{config: &Config{SIPRetention: owner}}
	end := int64(len(payload) + len(tail))
	stream := &bufferedSIPStream{
		factory: factory,
		retained: []sipRetainedRange{
			{begin: 0, end: int64(len(payload)), sequence: 321, data: payload, original: first.(*tcpOriginalMarker)},
			{begin: int64(len(payload)), end: end, sequence: reassembly.Sequence(321 + len(payload)), data: tail, original: last.(*tcpOriginalMarker)},
		},
	}
	group, err := stream.retainExactTCPOriginalsLocked(0, end)
	require.NoError(t, err)
	require.NotNil(t, group)
	t.Cleanup(group.Release)
	require.Nil(t, group.FiniteOrdinals())
	records := group.Records()
	require.Len(t, records, 3)
	require.Equal(t, pair[1], records[0].Data())
	require.Equal(t, whole.Packet.Data(), records[1].Data())
	require.Equal(t, pair[0], records[2].Data())
	group.Release()

	originalUsage := owner.Snapshot()
	last.(*tcpOriginalMarker).observation.ordinal = 0
	group, err = stream.retainExactTCPOriginalsLocked(0, end)
	require.NoError(t, err)
	require.Nil(t, group)
	require.Equal(t, originalUsage.PayloadBytes, owner.Snapshot().PayloadBytes)
	require.Equal(t, originalUsage.MetadataBytes, owner.Snapshot().MetadataBytes)
}

func replayFragmentTCPFixture(t *testing.T, pair [2][]byte, tail []byte) (fragments, whole capture.PacketInfo) {
	t.Helper()
	const seq, payloadLength = 321, 80
	ordinary := eventfixture.TCPFragmentFixtureWholeFrame(t, false, 25, seq+payloadLength, tail)
	var file bytes.Buffer
	writer := pcapgo.NewWriterNanos(&file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range [][]byte{pair[1], ordinary, pair[0]} {
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, int64(i)), CaptureLength: len(frame), Length: len(frame)}
		require.NoError(t, writer.WritePacket(ci, frame))
	}
	path := filepath.Join(t.TempDir(), "mixed.pcap")
	require.NoError(t, os.WriteFile(path, file.Bytes(), 0600))
	var packets []capture.PacketInfo
	options := capture.CaptureOptions{ReassembleIPFragments: true, RetainFragmentOriginals: true}
	require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", options,
		func(_ context.Context, input <-chan capture.PacketInfo) error {
			for packet := range input {
				packets = append(packets, packet)
			}
			return nil
		},
	))
	require.Len(t, packets, 2)
	require.NotNil(t, packets[1].FragmentOriginals)
	return packets[1], packets[0]
}
