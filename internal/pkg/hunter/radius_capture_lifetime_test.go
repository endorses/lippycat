//go:build all

package hunter

import (
	"context"
	"encoding/binary"
	"github.com/endorses/lippycat/internal/pkg/failover"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type radiusLifetimeStream struct {
	grpc.ClientStream
	ctx  context.Context
	sent chan *data.PacketBatch
}

func (s *radiusLifetimeStream) Context() context.Context { return s.ctx }
func (s *radiusLifetimeStream) CloseSend() error         { return nil }
func (s *radiusLifetimeStream) Recv() (*data.StreamControl, error) {
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}
func (s *radiusLifetimeStream) Send(batch *data.PacketBatch) error {
	select {
	case s.sent <- proto.Clone(batch).(*data.PacketBatch):
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

type radiusTransportGeneration struct {
	manager *forwarding.Manager
	stream  *radiusLifetimeStream
	cancel  context.CancelFunc
	workers sync.WaitGroup
	stop    sync.Once
}

func (g *radiusTransportGeneration) close(t *testing.T) {
	t.Helper()
	g.stop.Do(func() { g.cancel(); g.workers.Wait(); g.manager.Wait(); require.NoError(t, g.manager.Close()) })
}

type radiusLifetimeFixture struct {
	hunter      *Hunter
	packets     []capture.PacketInfo
	generations []*radiusTransportGeneration
}

func newRADIUSLifetimeFixture(t *testing.T, config radius.CorrelatorConfig) *radiusLifetimeFixture {
	t.Helper()
	h, err := New(Config{HunterID: "radius-lifetime", ProcessorAddr: "127.0.0.1:55555", Interfaces: []string{"eth0"}, CaptureInterfaces: emptyPathCaptureInterfaces(t), BufferSize: 32, BatchSize: 1, BatchTimeout: time.Hour, RADIUSScope: radius.CaptureScope{OperatorScope: "operator", ProfileRevision: "v1"}, RADIUSCorrelation: config})
	require.NoError(t, err)
	filter, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	h.applicationFilter = filter
	rules := []*management.Filter{
		{Id: "user", Enabled: true, Revision: 1, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice@example.test"},
		{Id: "compound", Enabled: true, Revision: 1, Type: management.FilterType_FILTER_RADIUS_COMPOUND, Radius: &management.RadiusFilterCriteria{GroupId: "account-and-line", Scope: &management.RadiusScopeBinding{OperatorScope: "operator", ProfileRevision: "v1", OriginNodeId: "radius-lifetime", SourceId: "eth0"}, Criteria: []*management.RadiusCriterion{{FilterId: "account", FilterRevision: 1, Kind: radius.PredicateUserName, Value: "alice@example.test", TargetKind: "nai"}, {FilterId: "line", FilterRevision: 1, Kind: radius.PredicateAttribute, Value: "57086c696e652d61", TargetKind: "line"}}}},
	}
	require.NoError(t, filter.UpdateFiltersChecked(rules))
	require.NoError(t, h.filterManager.SetInitialFilters(rules))
	require.NoError(t, h.captureManager.PrepareBuffer())
	require.NoError(t, h.captureManager.Start(rules))
	file, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	f := &radiusLifetimeFixture{hunter: h}
	for range 2 {
		raw, ci, err := reader.ReadPacketData()
		require.NoError(t, err)
		packet := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
		packet.Metadata().CaptureInfo = ci
		f.packets = append(f.packets, capture.PacketInfo{Packet: packet, LinkType: reader.LinkType(), Interface: "eth0"})
	}
	require.NoError(t, file.Close())
	t.Cleanup(func() {
		for _, g := range f.generations {
			g.close(t)
		}
		h.captureManager.Stop()
		filter.Close()
		require.NoError(t, h.Close())
	})
	return f
}

func (f *radiusLifetimeFixture) generation(t *testing.T) *radiusTransportGeneration {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	g := &radiusTransportGeneration{cancel: cancel, stream: &radiusLifetimeStream{ctx: ctx, sent: make(chan *data.PacketBatch, 32)}}
	g.manager = f.hunter.CreateForwardingManager(ctx, g.stream)
	g.manager.ReleaseAdmission()
	g.workers.Add(1)
	go g.manager.ForwardPackets(&g.workers)
	f.generations = append(f.generations, g)
	return g
}

func radiusLifetimePacket(t *testing.T, template capture.PacketInfo, at time.Time, change func([]byte)) capture.PacketInfo {
	t.Helper()
	raw := append([]byte(nil), template.Packet.Data()...)
	if change != nil {
		change(raw)
	}
	packet := gopacket.NewPacket(raw, template.LinkType, gopacket.Default)
	packet.Metadata().CaptureInfo = template.Packet.Metadata().CaptureInfo
	if !at.IsZero() {
		packet.Metadata().Timestamp = at
	}
	template.Packet = packet
	return template
}

func (f *radiusLifetimeFixture) send(t *testing.T, packet capture.PacketInfo) {
	t.Helper()
	require.True(t, f.hunter.captureManager.GetPacketBuffer().SendBlocking(packet))
}

func radiusLifetimeReceived(t *testing.T, g *radiusTransportGeneration) *data.CapturedPacket {
	t.Helper()
	select {
	case batch := <-g.stream.sent:
		require.Len(t, batch.Packets, 1)
		return batch.Packets[0]
	case <-time.After(2 * time.Second):
		t.Fatal("selected RADIUS packet did not reach current transport")
		return nil
	}
}

func (f *radiusLifetimeFixture) barrier(t *testing.T, g *radiusTransportGeneration, id byte, at time.Time) *data.CapturedPacket {
	t.Helper()
	f.send(t, radiusLifetimePacket(t, f.packets[0], at, func(raw []byte) { raw[14+20+8+1] = id }))
	got := radiusLifetimeReceived(t, g)
	require.Equal(t, uint8(id), got.GetRadius().GetMessage()[1], "earlier nonselected packets must not escape before the barrier")
	return got
}

func TestHunterRADIUSCaptureLifetimeSurvivesTransportReplacement(t *testing.T) {
	f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
	require.NoError(t, f.hunter.beginRun())
	defer f.hunter.finishRun()
	first := f.generation(t)
	f.send(t, f.packets[0])
	request := radiusLifetimeReceived(t, first)
	require.Equal(t, string(radius.AssociationRequest), request.Radius.AssociationStatus)
	require.Len(t, request.Radius.Direct, 2)
	require.Equal(t, "account-and-line", request.Radius.Direct[1].CriterionGroupId)
	require.Len(t, request.Radius.Direct[1].Criteria, 2)
	for _, ref := range request.Radius.Direct {
		require.Empty(t, ref.TaskId)
	}
	require.Empty(t, request.MatchedFilterIds, "ordinary RADIUS references stay distinct from generic filter IDs")
	validation, before := f.hunter.radiusProcessor.Stats()
	require.EqualValues(t, 1, validation.Valid)
	require.Equal(t, 1, before.Candidates)
	require.ErrorIs(t, f.hunter.Close(), ErrHunterRunning)
	require.ErrorIs(t, f.hunter.Start(context.Background()), ErrHunterRunning)
	first.close(t)
	second := f.generation(t)
	f.send(t, f.packets[1])
	response := radiusLifetimeReceived(t, second)
	require.Equal(t, string(radius.AssociationUnique), response.Radius.AssociationStatus)
	require.Len(t, response.Radius.Inherited, 2)
	for i := range request.Radius.Direct {
		require.True(t, proto.Equal(request.Radius.Direct[i], response.Radius.Inherited[i]))
	}
	require.Empty(t, response.Radius.Direct)
	require.True(t, proto.Equal(request.Radius.Scope, response.Radius.Scope))
	require.True(t, proto.Equal(request.Radius.RequestInstanceId, response.Radius.RequestInstanceId))
	validation, after := f.hunter.radiusProcessor.Stats()
	require.EqualValues(t, 2, validation.Valid)
	require.EqualValues(t, 1, after.Requests)
	require.EqualValues(t, 1, after.Unique)
	require.Equal(t, 1, after.Candidates, "closing a borrowed transport must preserve bounded capture state")
}

func TestHunterLiveRADIUSDeadlineUsesLocalClockAcrossTransportReplacement(t *testing.T) {
	start := time.Now()
	var elapsed atomic.Int64
	f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{
		Lifetime: 2 * time.Second, Now: func() time.Time { return start.Add(time.Duration(elapsed.Load())) },
	})
	first := f.generation(t)
	at := time.Unix(100, 0)
	f.send(t, radiusLifetimePacket(t, f.packets[0], at, nil))
	request := radiusLifetimeReceived(t, first)
	require.Equal(t, at.UnixNano(), request.GetRadius().GetRequestFirstSeenNs())
	first.close(t)
	second := f.generation(t)
	elapsed.Store(int64(time.Second))
	future := at.Add(time.Hour)
	response := radiusLifetimePacket(t, f.packets[1], future, nil)
	response.ObservationTime, response.ObservationTimeKnown = future, true
	f.send(t, response)
	selected := radiusLifetimeReceived(t, second)
	require.Equal(t, string(radius.AssociationUnique), selected.GetRadius().GetAssociationStatus())
	require.Equal(t, at.UnixNano(), selected.GetRadius().GetRequestFirstSeenNs())
	require.Equal(t, future.UnixNano(), selected.GetTimestampNs())
	require.Len(t, selected.GetRadius().GetInherited(), 2)
	elapsed.Store(int64(2 * time.Second))
	f.send(t, radiusLifetimePacket(t, f.packets[1], future, nil))
	f.barrier(t, second, 91, future.Add(time.Millisecond))
	_, counts := f.hunter.radiusProcessor.Stats()
	require.EqualValues(t, 1, counts.Expired)
}

func TestHunterRADIUSCaptureBoundaryAndSourceIsolation(t *testing.T) {
	f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
	first := f.generation(t)
	f.send(t, f.packets[0])
	request := radiusLifetimeReceived(t, first)
	first.close(t)
	second := f.generation(t)
	otherSource := f.packets[1]
	otherSource.Interface = "eth1"
	f.send(t, otherSource)
	f.barrier(t, second, 99, time.Time{})
	_, correlation := f.hunter.radiusProcessor.Stats()
	require.EqualValues(t, 1, correlation.Missing)
	// Use the actual capture manager replacement barrier, which is published only
	// after its old source has joined. Transport replacement alone did not do this.
	require.NoError(t, f.hunter.captureManager.Restart(f.hunter.filterManager.GetFilters()))
	boundary := f.hunter.captureManager.CaptureBoundary()
	require.False(t, boundary.IsZero())
	// An original queued before the boundary may retain direct selection but
	// cannot seed the new correlator, even if consumed after the source reopened.
	f.send(t, f.packets[0])
	queued := radiusLifetimeReceived(t, second)
	require.Equal(t, string(radius.AssociationMissing), queued.Radius.AssociationStatus)
	require.Len(t, queued.Radius.Direct, 2)
	require.NotEqual(t, request.Radius.Scope.Epoch, queued.Radius.Scope.Epoch)
	f.send(t, radiusLifetimePacket(t, f.packets[1], boundary.Add(time.Millisecond), nil))
	fresh := f.barrier(t, second, 100, boundary.Add(2*time.Millisecond))
	require.Equal(t, queued.Radius.Scope.Epoch, fresh.Radius.Scope.Epoch)
	_, correlation = f.hunter.radiusProcessor.Stats()
	require.EqualValues(t, 1, correlation.Missing)
	require.Equal(t, 1, correlation.Candidates)
}

func TestHunterRADIUSReconnectPreservesAmbiguityAndResourcePolicy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		maxPerKey int
		want      radius.AssociationStatus
	}{
		{"competing requests", 4, radius.AssociationAmbiguous},
		{"per-key quota", 1, radius.AssociationCapacitySuppressed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{MaxPerKey: tc.maxPerKey})
			first := f.generation(t)
			f.send(t, f.packets[0])
			radiusLifetimeReceived(t, first)
			malformed := radiusLifetimePacket(t, f.packets[0], time.Time{}, func(raw []byte) { binary.BigEndian.PutUint16(raw[14+20+8+2:], 19) })
			f.send(t, malformed)
			competitor := radiusLifetimePacket(t, f.packets[0], time.Time{}, func(raw []byte) { copy(raw[14+20+8+22:], []byte("other@example.test")) })
			f.send(t, competitor)
			f.barrier(t, first, 98, time.Time{})
			first.close(t)
			second := f.generation(t)
			f.send(t, f.packets[1])
			f.barrier(t, second, 99, time.Time{})
			validation, correlation := f.hunter.radiusProcessor.Stats()
			require.EqualValues(t, 1, validation.Malformed, "malformed validation counters survive transport replacement")
			if tc.want == radius.AssociationAmbiguous {
				require.EqualValues(t, 1, correlation.Ambiguous)
				require.EqualValues(t, 0, correlation.CapacityLosses)
			} else {
				require.EqualValues(t, 1, correlation.CapacitySuppressed)
				require.EqualValues(t, 1, correlation.CapacityLosses)
			}
			select {
			case unexpected := <-second.stream.sent:
				t.Fatalf("ambiguous or suppressed response escaped: %v", unexpected)
			default:
			}
		})
	}
}

func TestHunterRADIUSOwnerFollowsSingleRunAndClose(t *testing.T) {
	h, err := New(Config{HunterID: "radius-owner", ProcessorAddr: "127.0.0.1:55555"})
	require.NoError(t, err)
	require.NotNil(t, h.radiusProcessor)
	require.Same(t, h.radiusProcessor, h.packetForwardingConfig().CaptureRADIUSProcessor, "reliable producers and best-effort transports use the same owner")
	require.NoError(t, h.beginRun())
	require.ErrorIs(t, h.Close(), ErrHunterRunning)
	require.ErrorIs(t, h.Start(context.Background()), ErrHunterRunning)
	_, stats := h.radiusProcessor.Stats()
	require.False(t, stats.GlobalSuppressed, "active Close/Start rejection must not close capture state")
	require.Zero(t, stats.CapacityLosses)
	h.finishRun()
	require.ErrorIs(t, h.Start(context.Background()), ErrHunterAlreadyStarted)
	require.NoError(t, h.Close())
	_, stats = h.radiusProcessor.Stats()
	require.True(t, stats.GlobalSuppressed, "idle Close permanently releases the owner")
	require.NoError(t, h.Close())
	require.ErrorIs(t, h.Start(context.Background()), ErrHunterClosed)
}

var _ data.DataService_StreamPacketsClient = (*radiusLifetimeStream)(nil)

type radiusUnsupportedProcessor struct{}

func (radiusUnsupportedProcessor) ProcessPacket(capture.PacketInfo) bool { return false }

func TestHunterRADIUSRejectedStartupReleasesCaptureOwner(t *testing.T) {
	h, err := New(Config{HunterID: "radius-startup", ProcessorAddr: "127.0.0.1:55555"})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{{Id: "radius", Enabled: true, Revision: 1, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice@example.test"}}))
	h.SetPacketProcessor(radiusUnsupportedProcessor{})
	require.ErrorContains(t, h.Start(t.Context()), "unsupported by the capture path")
	require.Nil(t, h.captureManager.GetPacketBuffer(), "capability rejection precedes capture startup")
	_, stats := h.radiusProcessor.Stats()
	require.True(t, stats.GlobalSuppressed, "rejected startup still releases its single-use capture owner")
	require.ErrorIs(t, h.Start(t.Context()), ErrHunterClosed, "the run owner performs final resource closure before returning")
}

func TestHunterRADIUSReconnectRechecksCurrentTypedCriteria(t *testing.T) {
	f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
	first := f.generation(t)
	f.send(t, f.packets[0])
	radiusLifetimeReceived(t, first)
	first.close(t)
	// Both original criteria are retired. A still-unique request cannot inherit
	// evidence whose ordinary filter revision is no longer current.
	require.NoError(t, f.hunter.applicationFilter.UpdateFiltersChecked([]*management.Filter{{Id: "user", Enabled: true, Revision: 2, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice@example.test"}}))
	second := f.generation(t)
	f.send(t, f.packets[1])
	current := f.barrier(t, second, 99, time.Time{})
	require.Len(t, current.Radius.Direct, 1)
	require.EqualValues(t, 2, current.Radius.Direct[0].Criteria[0].FilterRevision)
	_, stats := f.hunter.radiusProcessor.Stats()
	require.EqualValues(t, 1, stats.Unique)
	require.EqualValues(t, 2, stats.StaleReferences)
}

func TestHunterRADIUSExclusionReopenRotatesCaptureCorrelation(t *testing.T) {
	f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
	// Inject deterministic DNS into the real capture manager, before any RADIUS
	// observations exist. Both initial and replacement readers use real offline
	// source opens; generated packets enter the same producer queue as live data.
	f.hunter.captureManager.Stop()
	endpoint := failover.Endpoint{Address: "relay.example:55555"}
	address := netip.MustParseAddr("192.0.2.10")
	manager := huntercapture.New(huntercapture.Config{HunterID: f.hunter.config.HunterID, BufferSize: 32, Processors: []failover.Endpoint{endpoint}, CaptureInterfaces: emptyPathCaptureInterfaces(t), ResolveProcessor: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{address}, nil }}, t.Context())
	f.hunter.captureManager = manager
	rules := f.hunter.filterManager.GetFilters()
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, rules))
	require.NoError(t, manager.Start(rules))
	at := time.Now().Add(-time.Second)
	first := f.generation(t)
	f.send(t, radiusLifetimePacket(t, f.packets[0], at, nil))
	request := radiusLifetimeReceived(t, first)
	first.close(t)
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, rules))
	require.True(t, manager.CaptureBoundary().IsZero(), "unchanged processor peer preserves capture continuity")
	second := f.generation(t)
	f.send(t, radiusLifetimePacket(t, f.packets[1], at.Add(time.Millisecond), nil))
	response := radiusLifetimeReceived(t, second)
	require.Equal(t, string(radius.AssociationUnique), response.Radius.AssociationStatus)
	require.Equal(t, request.Radius.Scope.Epoch, response.Radius.Scope.Epoch)
	// A second request remains pending immediately before a DNS-driven reopen.
	pending := f.barrier(t, second, 98, at.Add(2*time.Millisecond))
	address = netip.MustParseAddr("192.0.2.11")
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, rules))
	boundary := manager.CaptureBoundary()
	require.False(t, boundary.IsZero())
	f.send(t, radiusLifetimePacket(t, f.packets[1], boundary.Add(time.Millisecond), func(raw []byte) { raw[14+20+8+1] = 98 }))
	fresh := f.barrier(t, second, 99, boundary.Add(2*time.Millisecond))
	require.NotEqual(t, pending.Radius.Scope.Epoch, fresh.Radius.Scope.Epoch)
	_, stats := f.hunter.radiusProcessor.Stats()
	require.EqualValues(t, 1, stats.Missing, "pending old request cannot inherit across a real exclusion-driven source gap")
	require.Zero(t, stats.Expired, "fixture must prove epoch rotation, not mere timeout")
	require.Equal(t, 1, stats.Candidates)
	unchangedBoundary := manager.CaptureBoundary()
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, rules))
	require.Equal(t, unchangedBoundary, manager.CaptureBoundary())
}
