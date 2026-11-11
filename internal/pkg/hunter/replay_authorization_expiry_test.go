//go:build all

package hunter

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type replayExpiryPolicyInstaller struct{}

func (replayExpiryPolicyInstaller) Restart([]*management.Filter) error             { return nil }
func (replayExpiryPolicyInstaller) ApplyInitialFilters([]*management.Filter) error { return nil }
func (replayExpiryPolicyInstaller) MarkDisconnected()                              {}

type replayExpirySnapshotConnection struct {
	snapshot *management.SignedPolicySnapshot
}

func (c replayExpirySnapshotConnection) Invoke(_ context.Context, method string, _ any, result any, _ ...grpc.CallOption) error {
	if method != management.FilterPolicyService_GetSnapshot_FullMethodName {
		return errors.New("unexpected RPC")
	}
	proto.Merge(result.(proto.Message), c.snapshot)
	return nil
}
func (replayExpirySnapshotConnection) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, errors.New("unused policy subscription")
}

func TestPausedReplayQueuedSIPExpiresOnIndependentAuthorizationClock(t *testing.T) {
	config, signer := policyfixture.Config(t)
	config.Owner = "li"
	config = policyfixture.Encrypted(t, config)
	verifier, err := filterpolicy.NewVerifier(config)
	require.NoError(t, err)
	filter := &management.Filter{Id: "li-original-task-0", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}
	until := time.Now().Add(time.Minute)
	signed, err := verifier.SignSnapshot(signer, &management.PolicySnapshot{ProtocolVersion: 1, OwnerKind: "li", Domain: config.Domain, AuthorityId: config.AuthorityID, Revision: 1,
		Filters: []*management.Filter{filter}, SourceIds: []string{"edge"}, CaptureAuthority: []byte("installed-task"), AllowOfflineCapture: true,
		ValidFromNs: time.Now().Add(-time.Minute).UnixNano(), ValidUntilNs: until.UnixNano()})
	require.NoError(t, err)
	config.SigningKeyFile = ""
	policy := filtering.New("edge", replayExpiryPolicyInstaller{}, replayExpiryPolicyInstaller{})
	require.NoError(t, policy.InitializeSharedPolicy(config, []string{"sip_user"}))
	t.Cleanup(func() { require.NoError(t, policy.CloseSharedPolicy()) })
	require.NoError(t, policy.InitializePolicy(t.Context(), replayExpirySnapshotConnection{signed}))
	var authorizationNow atomic.Int64
	authorizationNow.Store(time.Now().UnixNano())
	allowed := func(time.Time) bool { return policy.CaptureAllowed(time.Unix(0, authorizationNow.Load())) }
	require.True(t, allowed(time.Time{}))

	observation := observationclock.NewReplay()
	filterOwner, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observation)
	require.NoError(t, err)
	t.Cleanup(filterOwner.Close)
	require.NoError(t, filterOwner.UpdateFiltersChecked([]*management.Filter{filter}))
	ctx, cancel := context.WithCancel(t.Context())
	buffer := capture.NewPacketBuffer(ctx, 2)
	collector := stats.New()
	pool := payloadbudget.New(1 << 20)
	published := make(chan *pipeline.PacketBatch, 1)
	manager := forwarding.New(forwarding.Config{HunterID: "edge", BatchSize: 100, BatchTimeout: time.Hour, RequireCaptureProvenance: true, CaptureAllowed: allowed, ForwardingPayloadPool: pool,
		ValidateCaptureSelection: func(envelope *pipeline.PacketEnvelope) bool {
			return allowed(time.Time{}) && policy.CaptureSelectionAllowed(envelope.MatchedFilterIDs)
		},
		BatchSink: func(batch *pipeline.PacketBatch) error { published <- batch; return nil },
	}, collector, mailForwardingBufferProvider{buffer}, ctx, nil)
	manager.SetApplicationFilter(filterOwner)
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	t.Cleanup(func() { cancel(); buffer.Close(); workers.Wait(); require.NoError(t, manager.Close()) })
	info := boundaryPacket(t, boundarySIP("paused-replay", true), false, 5060)
	first := time.Unix(-1000, 0)
	info.Packet.Metadata().Timestamp = first
	info.SourcePath, info.ObservationTime, info.ObservationTimeKnown = "paused.pcap", first, true
	require.True(t, buffer.Send(info))
	require.Eventually(t, func() bool { return collector.GetMatched() == 1 }, time.Second, time.Millisecond)
	// This real processing boundary joins the first record's AddPacketToBatch.
	// No next record, EOF or timer flush is supplied: replay is now paused with
	// selected SIP bytes owned by the native batch queue.
	require.NoError(t, manager.WithCaptureBoundary(func() error { return nil }))
	require.Positive(t, pool.Snapshot().Bytes)
	require.Empty(t, published)
	require.Equal(t, first, observation.Now())
	matched, _, originalProof := filterOwner.MatchPacketWithSelectionProof(info.Packet)
	require.True(t, matched)

	// Only the independently installed signed lease clock reaches its exact
	// deadline. The retained packet's capture timestamp is deliberately frozen.
	authorizationNow.Store(signed.Snapshot.ValidUntilNs)
	require.False(t, allowed(time.Time{}))
	stillCurrent, _ := filterOwner.CurrentSelection(originalProof)
	require.True(t, stillCurrent, "ordinary predicate continuity cannot extend signed authorization")
	require.Equal(t, first, observation.Now())
	manager.SendBatch()
	require.Empty(t, published, "queued replay SIP must be refused at release after independent authorization expiry")
	require.EqualValues(t, 1, collector.GetDropped())
	require.Zero(t, pool.Snapshot().Bytes)
	require.Equal(t, first, observation.Now(), "release and authorization checks cannot age replay retention")

	observation.Advance(first.Add(-time.Minute))
	old := captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
	old.LocalSelection = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(originalProof)}
	_, err = manager.AddObservedPacket(old)
	require.ErrorIs(t, err, forwarding.ErrCaptureProvenance, "backward replay and the same frozen predicate proof cannot revive expired capture authority")
	require.Equal(t, first, observation.Now())
}
