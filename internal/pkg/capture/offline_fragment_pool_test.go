package capture

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOfflineIPv4LimitsAcrossThreePrimedFileArguments(t *testing.T) {
	frames := udpFragmentFrames(t, false, 5060, []byte("an identical IPv4 tuple and ID in every file"))
	progress := multidomainUDP(t, layers.LinkTypeRaw, 9999, "cursor ready")
	// Reach the first emitted packet with a fragment still retained. Repeating
	// the same file argument also challenges the independent correlation keys.
	path := writeSafetyPCAP(t, []safetyRecord{{frames[0], time.Unix(100, 0)}, {progress, time.Unix(101, 0)}})
	for _, tc := range []struct {
		name   string
		config IPv4DefragConfig
		want   FragmentRejectionCounts
	}{
		{"datagrams", IPv4DefragConfig{MaxDatagrams: 2}, FragmentRejectionCounts{DatagramLimit: 1}},
		{"payload bytes", IPv4DefragConfig{MaxPayloadBytes: 48}, FragmentRejectionCounts{PayloadLimit: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reports []OfflineFragmentDiagnostics
			ctx := WithOfflineFragmentObserver(WithIPv4DefragConfig(t.Context(), tc.config), func(r OfflineFragmentDiagnostics) { reports = append(reports, r) })
			err := RunOfflineOrderedStream(ctx, fragmentDiagnosticsDevices([]string{path, path, path}), "", func(context.Context, <-chan PacketInfo) error {
				t.Error("consumer started before all three file arguments were primed")
				return nil
			})
			require.ErrorContains(t, err, "capacity")
			require.Equal(t, []OfflineFragmentDiagnostics{{IPv4: IPv4DefragSnapshot{ObservedFragments: 3, RejectedFragments: 1, Rejections: tc.want}}}, reports)
		})
	}
}

func TestOfflineIPv4EOFReleasesOnlyItsOwnFragments(t *testing.T) {
	aPayload := []byte("first file has its own complete UDP message")
	cPayload := []byte("third file has a distinct complete message")
	a := udpFragmentFrames(t, false, 5060, aPayload)
	c := udpFragmentFrames(t, false, 5060, cPayload)
	marker := multidomainUDP(t, layers.LinkTypeRaw, 9999, "cursor ready")
	paths := []string{
		writeSafetyPCAP(t, []safetyRecord{{a[0], time.Unix(100, 0)}, {marker, time.Unix(101, 0)}, {a[1], time.Unix(105, 0)}}),
		writeSafetyPCAP(t, []safetyRecord{{a[1], time.Unix(100, 0)}}),
		writeSafetyPCAP(t, []safetyRecord{{c[0], time.Unix(100, 0)}, {marker, time.Unix(102, 0)}, {c[1], time.Unix(106, 0)}}),
	}
	var reports []OfflineFragmentDiagnostics
	ctx := WithOfflineFragmentObserver(WithIPv4DefragConfig(t.Context(), IPv4DefragConfig{MaxDatagrams: 2}), func(r OfflineFragmentDiagnostics) { reports = append(reports, r) })
	var packets []PacketInfo
	require.NoError(t, RunOfflineOrderedStream(ctx, fragmentDiagnosticsDevices(paths), "", fragmentDiagnosticsCollect(&packets)))
	require.Len(t, packets, 4)
	require.Equal(t, aPayload, packets[2].Packet.TransportLayer().LayerPayload())
	require.Equal(t, paths[0], packets[2].Provenance.SourcePath)
	require.Equal(t, cPayload, packets[3].Packet.TransportLayer().LayerPayload())
	require.Equal(t, paths[2], packets[3].Provenance.SourcePath)
	require.Equal(t, []OfflineFragmentDiagnostics{{IPv4: IPv4DefragSnapshot{ObservedFragments: 5, CompletedDatagrams: 2}}}, reports)
}

func TestOfflineIPv4SectionRetiresOnlyItsOwnFragments(t *testing.T) {
	first := udpFragmentFrames(t, false, 5060, []byte("first file remains open across the section change"))
	second := udpFragmentFrames(t, false, 5060, []byte("second file keeps its own fragment credits"))
	marker := multidomainUDP(t, layers.LinkTypeRaw, 9999, "cursor ready")
	path := writeSafetyPCAP(t, []safetyRecord{{first[0], time.Unix(100, 0)}, {marker, time.Unix(105, 0)}, {first[1], time.Unix(107, 0)}})
	fixture := multidomainFixture{}
	fixture.section(binary.LittleEndian)
	fixture.intf(layers.LinkTypeRaw, 6, 0)
	fixture.packet(6, 0, 100_000_000, second[0])
	fixture.packet(6, 0, 101_000_000, marker)
	fixture.section(binary.BigEndian)
	fixture.intf(layers.LinkTypeRaw, 6, 0)
	// Different namespace and still the same tuple/ID. A remaining old
	// reservation would exhaust the two-datagram ceiling on this first piece.
	fixture.packet(6, 0, 102_000_000, second[0])
	fixture.packet(6, 0, 103_000_000, second[1])
	var reports []OfflineFragmentDiagnostics
	ctx := WithOfflineFragmentObserver(WithIPv4DefragConfig(t.Context(), IPv4DefragConfig{MaxDatagrams: 2}), func(r OfflineFragmentDiagnostics) { reports = append(reports, r) })
	var packets []PacketInfo
	require.NoError(t, RunOfflineOrderedStream(ctx, fragmentDiagnosticsDevices([]string{path, multidomainPath(t, fixture.raw)}), "", fragmentDiagnosticsCollect(&packets)))
	require.Len(t, packets, 4)
	require.Equal(t, []OfflineFragmentDiagnostics{{IPv4: IPv4DefragSnapshot{ObservedFragments: 5, CompletedDatagrams: 2}}}, reports)
	require.Equal(t, path, packets[3].Provenance.SourcePath)
}

func TestOfflineIPv4CanceledPassReleasesPrimedFileArguments(t *testing.T) {
	frames := udpFragmentFrames(t, false, 5060, []byte("pending on each file until canceled"))
	marker := multidomainUDP(t, layers.LinkTypeRaw, 9999, "cursor ready")
	path := writeSafetyPCAP(t, []safetyRecord{{frames[0], time.Unix(100, 0)}, {marker, time.Unix(101, 0)}})
	var reports []OfflineFragmentDiagnostics
	ctx, cancel := context.WithCancel(WithOfflineFragmentObserver(WithIPv4DefragConfig(t.Context(), IPv4DefragConfig{MaxDatagrams: 2}), func(r OfflineFragmentDiagnostics) { reports = append(reports, r) }))
	defer cancel()
	var admitted IPv4DefragSnapshot
	err := RunOfflineOrderedStream(ctx, fragmentDiagnosticsDevices([]string{path, path}), "", func(readCtx context.Context, _ <-chan PacketInfo) error {
		pool := readCtx.Value(offlineIPv4PoolKey{}).(*IPv4Defragmenter)
		admitted = pool.AggregateSnapshot()
		cancel()
		return readCtx.Err()
	})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, IPv4DefragSnapshot{ObservedFragments: 2, InFlightDatagrams: 2, InFlightFragments: 2, InFlightPayloadBytes: 48}, admitted)
	require.Equal(t, []OfflineFragmentDiagnostics{{IPv4: IPv4DefragSnapshot{ObservedFragments: 2}}}, reports)
}

func TestOfflineIPOrderedLookaheadPreservesEarlierFile(t *testing.T) {
	for _, family := range []string{"IPv4", "IPv6"} {
		t.Run(family, func(t *testing.T) {
			ipv6 := family == "IPv6"
			payload := []byte("the later sibling timestamp cannot expire earlier file records")
			frames := udpFragmentFrames(t, ipv6, 5060, payload)
			marker := multidomainUDP(t, layers.LinkTypeRaw, 9999, "cursor ready")
			first := writeSafetyPCAP(t, []safetyRecord{{frames[0], time.Unix(100, 0)}, {marker, time.Unix(100, 100)}, {frames[1], time.Unix(100, 200)}})
			later := writeSafetyPCAP(t, []safetyRecord{{marker, time.Unix(102, 0)}})
			var reports []OfflineFragmentDiagnostics
			clockCtx := WithIPv4DefragConfig(t.Context(), IPv4DefragConfig{StaleAge: time.Second})
			clockCtx = WithIPv6DefragConfig(clockCtx, IPv6DefragConfig{StaleAge: time.Second})
			ctx := WithOfflineFragmentObserver(clockCtx, func(r OfflineFragmentDiagnostics) { reports = append(reports, r) })
			var packets []PacketInfo
			require.NoError(t, RunOfflineOrderedStream(ctx, fragmentDiagnosticsDevices([]string{first, later}), "", fragmentDiagnosticsCollect(&packets)))
			require.Len(t, packets, 3)
			require.Equal(t, payload, packets[1].Packet.TransportLayer().LayerPayload())
			require.Equal(t, first, packets[1].Provenance.SourcePath)
			require.Equal(t, later, packets[2].Provenance.SourcePath)
			want := OfflineFragmentDiagnostics{IPv4: IPv4DefragSnapshot{ObservedFragments: 2, CompletedDatagrams: 1}}
			if ipv6 {
				want = OfflineFragmentDiagnostics{IPv6: IPv6DefragSnapshot{ObservedFragments: 2, CompletedDatagrams: 1}}
			}
			require.Equal(t, []OfflineFragmentDiagnostics{want}, reports)
		})
	}
}

func TestOfflineIPSourceOrderKeepsPassClockAcrossFileArguments(t *testing.T) {
	for _, family := range []string{"IPv4", "IPv6"} {
		t.Run(family, func(t *testing.T) {
			ipv6 := family == "IPv6"
			payload := []byte("the earlier file establishes the finite pass clock")
			frames := udpFragmentFrames(t, ipv6, 5060, payload)
			excluded := multidomainUDP(t, layers.LinkTypeRaw, 9998, "filtered out")
			first := writeSafetyPCAP(t, []safetyRecord{{excluded, time.Unix(200, 0)}})
			next := writeSafetyPCAP(t, []safetyRecord{{frames[0], time.Unix(100, 0)}, {frames[1], time.Unix(199, 0)}})
			var reports []OfflineFragmentDiagnostics
			clockCtx := WithIPv4DefragConfig(t.Context(), IPv4DefragConfig{StaleAge: time.Second})
			clockCtx = WithIPv6DefragConfig(clockCtx, IPv6DefragConfig{StaleAge: time.Second})
			ctx := WithOfflineFragmentObserver(clockCtx, func(r OfflineFragmentDiagnostics) { reports = append(reports, r) })
			var packets []PacketInfo
			require.NoError(t, RunOfflineSourceOrderStream(ctx, []string{first, next}, "(ip[6:2] & 0x3fff != 0) or (ip6[6] = 44)", CaptureOptions{ReassembleIPFragments: true}, fragmentDiagnosticsCollect(&packets)))
			require.Len(t, packets, 1)
			require.Equal(t, payload, packets[0].Packet.TransportLayer().LayerPayload())
			require.Equal(t, time.Unix(199, 0).UTC(), packets[0].Packet.Metadata().Timestamp.UTC())
			require.True(t, packets[0].ObservationTimeKnown)
			require.Equal(t, time.Unix(200, 0).UTC(), packets[0].ObservationTime.UTC())
			want := OfflineFragmentDiagnostics{IPv4: IPv4DefragSnapshot{ObservedFragments: 2, CompletedDatagrams: 1}}
			if ipv6 {
				want = OfflineFragmentDiagnostics{IPv6: IPv6DefragSnapshot{ObservedFragments: 2, CompletedDatagrams: 1}}
			}
			require.Equal(t, []OfflineFragmentDiagnostics{want}, reports)
		})
	}
}
