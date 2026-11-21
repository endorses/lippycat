//go:build (processor || tap || all) && li

package processor

import (
	"math"
	"net"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type liSourceSnapshotProbe struct {
	source.PacketSource
	stats source.Stats
	reads int
}

func (p *liSourceSnapshotProbe) Stats() source.Stats { p.reads++; return p.stats }

func TestLISourceCountersSingleSnapshotAvailabilityAndIndependentScope(t *testing.T) {
	m := li.NewManager(li.ManagerConfig{Enabled: true}, nil)
	t.Cleanup(m.Stop)
	for _, tc := range []struct {
		name, epoch string
		known, sat  bool
		qualified   bool
	}{
		{"legacy", "", false, false, false},
		{"empty epoch", "", true, true, false},
		{"unknown marker", "source", false, true, false},
		{"exact maximum", "source", true, false, true},
		{"overflow", "source", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := &liSourceSnapshotProbe{stats: source.Stats{CounterEpoch: tc.epoch, CountersSaturatedKnown: tc.known, CountersSaturated: tc.sat,
				RTPOwnershipUnresolved: math.MaxUint64, RTPOwnershipAmbiguous: math.MaxUint64, IdentityInheritanceSuppressed: math.MaxUint64}}
			p := &Processor{liManager: m, packetSource: probe}
			dst := &management.ProcessorStats{}
			p.populateLIEncodingStats(dst)
			require.Equal(t, 1, probe.reads, "epoch, marker and attribution values use one source snapshot")
			require.EqualValues(t, uint64(math.MaxUint64), dst.LiEncoding.RtpOwnershipUnresolved)
			require.EqualValues(t, uint64(math.MaxUint64), dst.LiEncoding.RtpOwnershipAmbiguous)
			require.EqualValues(t, uint64(math.MaxUint64), dst.LiEncoding.IdentityInheritanceSuppressed)
			if tc.qualified {
				require.Equal(t, tc.epoch, dst.LiEncoding.SourceCounters.CounterEpoch)
				require.EqualValues(t, 1, dst.LiEncoding.SourceCounters.Version)
				require.Equal(t, tc.sat, dst.LiEncoding.SourceCounters.CountersSaturated)
			} else {
				require.Nil(t, dst.LiEncoding.SourceCounters)
			}
			require.False(t, dst.LiEncoding.InheritedCounters.CountersSaturated)
			require.NotEqual(t, tc.epoch, dst.LiEncoding.InheritedCounters.CounterEpoch)
			populateLISourceAttributionStats(dst.LiEncoding, source.Stats{})
			require.Nil(t, dst.LiEncoding.SourceCounters, "reuse clears a formerly qualified source")
			require.Zero(t, dst.LiEncoding.RtpOwnershipUnresolved)
		})
	}
	for _, receipt := range []source.PacketSource{nil, source.NewGRPCSource(source.GRPCSourceConfig{BatchBuffer: 1})} {
		p := &Processor{liManager: m, packetSource: receipt}
		dst := &management.ProcessorStats{}
		p.populateLIEncodingStats(dst)
		require.Nil(t, dst.LiEncoding.SourceCounters)
		require.Zero(t, dst.LiEncoding.RtpOwnershipUnresolved)
	}
}

func TestLISourceCountersActualNativeAttributionAndVirtualHunterAlias(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unresolved-rtp.pcap")
	packet := phase9RTPPacket(t, net.ParseIP("192.0.2.10"), net.ParseIP("198.51.100.20"), 10000, 20000)
	writeTestPCAP(t, path, packet.Data())
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "native-attribution", ProtocolMode: "voip", OfflineFiles: []string{path}, BatchSize: 1, BatchBuffer: 4, BufferSize: 4})
	voip := voipprocessor.New(voipprocessor.DefaultConfig())
	t.Cleanup(voip.Close)
	local.SetVoIPProcessor(voipprocessor.NewSourceAdapter(voip))
	epoch := local.Stats().CounterEpoch
	require.NotEmpty(t, epoch)
	done := make(chan error, 1)
	go func() { done <- local.Start(t.Context()) }()
	for batch := range local.Batches() {
		batch.RunBeforeProcess()
		batch.RunAfterProcess()
	}
	require.NoError(t, <-done)
	snapshot := local.Stats()
	require.EqualValues(t, 1, snapshot.RTPOwnershipUnresolved, "real finite RTP input has no authoritative call")
	require.Zero(t, snapshot.RTPOwnershipAmbiguous)
	require.Zero(t, snapshot.IdentityInheritanceSuppressed, "no identity selection was configured")
	require.Zero(t, snapshot.PacketsDropped)
	m := li.NewManager(li.ManagerConfig{Enabled: true}, nil)
	t.Cleanup(m.Stop)
	p := &Processor{liManager: m, packetSource: local, config: Config{ProcessorID: "native-attribution"}, sessionOutputManager: newSessionOutputManager(nil, nil)}
	for _, saturated := range []bool{false, true} {
		if saturated {
			// The source marker is shared with other native diagnostics. It does
			// not assert that these particular attribution totals overflowed.
			local.MarkCountersSaturated()
		}
		virtual := p.SynthesizeVirtualHunter().Stats
		dst := &management.ProcessorStats{}
		p.populateLIEncodingStats(dst)
		wire, err := proto.Marshal(&management.StatusResponse{ProcessorStats: dst})
		require.NoError(t, err)
		var response management.StatusResponse
		require.NoError(t, proto.Unmarshal(wire, &response))
		got := response.ProcessorStats.LiEncoding
		require.Equal(t, epoch, got.SourceCounters.CounterEpoch)
		require.Equal(t, virtual.CounterEpoch, got.SourceCounters.CounterEpoch)
		require.Equal(t, virtual.GetCountersSaturated(), got.SourceCounters.CountersSaturated)
		require.Equal(t, saturated, got.SourceCounters.CountersSaturated)
		require.Equal(t, virtual.RtpOwnershipUnresolved, got.RtpOwnershipUnresolved)
		require.Equal(t, virtual.RtpOwnershipAmbiguous, got.RtpOwnershipAmbiguous)
		require.Equal(t, virtual.IdentityInheritanceSuppressed, got.IdentityInheritanceSuppressed)
		require.Zero(t, virtual.PacketsDropped)
		require.NotEqual(t, got.SourceCounters.CounterEpoch, got.DiagnosticCounters.CounterEpoch)
		require.NotEqual(t, got.SourceCounters.CounterEpoch, got.InheritedCounters.CounterEpoch)
		require.False(t, got.InheritedCounters.CountersSaturated)
	}
}
