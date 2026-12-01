package voip

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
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

func TestLiveFragmentTCPOriginalRequiresNativeCaptureAuthority(t *testing.T) {
	payload := bytes.Repeat([]byte{0xaa}, 80)
	frames := eventfixture.TCPFragmentFrames(t, false, 24, 321, payload)
	info, _ := replayFragmentTCPFixture(t, frames, []byte("complete segment"))
	input := info.FragmentOriginalRecords()
	members := make([]packetview.FragmentRecord, input.Len())
	for i := range members {
		raw, link, ci, ordinal, known := input.Record(i)
		members[i] = packetview.FragmentRecord{Data: raw, Capture: ci, LinkType: link, PhysicalOrdinal: ordinal, TimestampKnown: known}
	}
	group, err := packetview.NewLiveFragmentOriginalsOnHandle(members, 7, 9)
	require.NoError(t, err)
	info.Provenance, info.SourcePath = nil, ""
	info.FragmentOriginals = group
	scope, err := observationscope.New(observationscope.Facts{
		NodeID: "tap", CaptureEpoch: "activation", InterfaceName: "eth0", LiveHandleIndex: 9, LiveHandleIndexKnown: true,
	})
	require.NoError(t, err)
	info.ObservationScope = scope
	capture.StampObservationScope(info.Packet, scope)
	_, err = capture.VerifyLiveFragmentRecipeScope(group, info.Packet.Data(), info.LinkType, nil)
	require.NoError(t, err)
	owner := sipretention.New(0, 0)
	marker, release, err := RetainLiveFragmentTCPOriginal(info, owner)
	require.NoError(t, err)
	require.Nil(t, marker)
	require.Nil(t, release)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestFragmentTCPOriginalGroupsRejectDuplicateOrdinalsAndFenceLiveWire(t *testing.T) {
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
	ordinals, membership := group.finiteReplayObservation()
	require.Equal(t, []uint64{0, 1, 2}, ordinals)
	require.Equal(t, []packetview.TCPFragmentCompletion{{Ordinal: 2, Known: true}, {}, {Ordinal: 2, Known: true}}, membership)
	want := [][]byte{pair[1], whole.Packet.Data(), pair[0]}
	require.Len(t, group.Records(), len(want))
	for i, record := range group.Records() {
		require.Equal(t, want[i], record.Data())
	}
	group.Release()

	// The transport owns its extra directory alongside the globally ordered
	// records. The native whole segment has no fragment membership.
	wireFirst, releaseWireFirst, err := retainFiniteWireFragmentTCPOriginal(fragments, owner)
	require.NoError(t, err)
	require.NotNil(t, releaseWireFirst)
	t.Cleanup(releaseWireFirst)
	stream.retained[0].original = wireFirst.(*tcpOriginalMarker)
	group, err = stream.retainExactTCPOriginalsLocked(0, end)
	require.NoError(t, err)
	require.NotNil(t, group)
	t.Cleanup(group.Release)
	require.Nil(t, group.FiniteOrdinals(), "v1 cannot carry fragmented TCP originals")
	ordinals, completions := group.finiteReplayObservation()
	require.Equal(t, []uint64{0, 1, 2}, ordinals)
	require.Equal(t, []packetview.TCPFragmentCompletion{{Ordinal: 2, Known: true}, {}, {Ordinal: 2, Known: true}}, completions)
	for i, record := range group.Records() {
		require.Equal(t, want[i], record.Data())
	}
	group.Release()
	stream.retained[0].original = first.(*tcpOriginalMarker)
	releaseWireFirst()

	originalUsage := owner.Snapshot()
	last.(*tcpOriginalMarker).observation.ordinal = 0
	group, err = stream.retainExactTCPOriginalsLocked(0, end)
	require.NoError(t, err)
	require.Nil(t, group)
	require.Equal(t, originalUsage.PayloadBytes, owner.Snapshot().PayloadBytes)
	require.Equal(t, originalUsage.MetadataBytes, owner.Snapshot().MetadataBytes)

	// With the identities minted by live capture, both segment kinds share
	// one physical publication, including at the local output boundary.
	firstMarker, lastMarker := first.(*tcpOriginalMarker), last.(*tcpOriginalMarker)
	scope, err := observationscope.New(observationscope.Facts{
		NodeID: "tap", CaptureEpoch: "activation", InterfaceName: "eth0", LiveHandleIndex: 9, LiveHandleIndexKnown: true,
	})
	require.NoError(t, err)
	firstMarker.scope, lastMarker.scope = scope, scope
	firstMarker.observation = tcpOriginalObservation{ordinal: 2, liveGeneration: 7, liveHandle: 9}
	lastMarker.observation = tcpOriginalObservation{ordinal: 1, liveGeneration: 7, liveHandle: 9}
	group, err = stream.retainExactTCPOriginalsLocked(0, end)
	require.NoError(t, err)
	require.NotNil(t, group)
	t.Cleanup(group.Release)
	require.EqualValues(t, 7, group.LiveCaptureGeneration())
	provenance, ordinals := group.LiveObservation()
	require.Empty(t, provenance)
	require.Nil(t, ordinals)
	require.Len(t, group.Records(), len(want))
	for i, record := range group.Records() {
		require.Equal(t, want[i], record.Data())
	}
	group.Release()

	firstMarker.wireFragment = true
	group, err = stream.retainExactTCPOriginalsLocked(0, end)
	require.NoError(t, err)
	require.NotNil(t, group)
	t.Cleanup(group.Release)
	legacyProvenance, legacyOrdinals := group.LiveObservation()
	require.Empty(t, legacyProvenance)
	require.Nil(t, legacyOrdinals)
	wireProvenance, wireOrdinals, wireCompletions := group.liveWireObservation()
	require.Equal(t, packetview.LiveTCPProvenance{
		CaptureEpoch: scope.CaptureEpoch(), HandleIndex: 9, PolicyGeneration: 7, CompletionOrdinal: 1,
	}, wireProvenance)
	require.Equal(t, []uint64{0, 1, 2}, wireOrdinals)
	require.Equal(t, []packetview.TCPFragmentCompletion{{Ordinal: 2, Known: true}, {}, {Ordinal: 2, Known: true}}, wireCompletions)
	group.Release()

	lastMarker.observation.liveGeneration++
	group, err = stream.retainExactTCPOriginalsLocked(0, end)
	require.NoError(t, err)
	require.Nil(t, group)
	require.Equal(t, originalUsage.PayloadBytes, owner.Snapshot().PayloadBytes)
	require.Equal(t, originalUsage.MetadataBytes, owner.Snapshot().MetadataBytes)
}

func TestTapTCPFragmentsOutsideExactEventExtentKeepPCAPOwnership(t *testing.T) {
	payload := bytes.Repeat([]byte{0xaa}, 80)
	pair := eventfixture.TCPFragmentFrames(t, false, 24, 321, payload)
	pair[0] = append(pair[0], 0xff)
	info, _ := replayFragmentTCPFixture(t, pair, []byte("complete segment"))
	owner := sipretention.New(0, 0)
	native, release, err := RetainFiniteFragmentTCPOriginal(info, owner)
	require.NoError(t, err)
	require.NotNil(t, native)
	t.Cleanup(release)
	require.False(t, native.(*tcpOriginalMarker).wireFragment)
	require.Equal(t, pair[0], native.(*tcpOriginalMarker).fragments[1].record.Data())

	wire, releaseWire, err := retainFiniteWireFragmentTCPOriginal(info, owner)
	require.NoError(t, err)
	require.Nil(t, wire)
	require.Nil(t, releaseWire)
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
