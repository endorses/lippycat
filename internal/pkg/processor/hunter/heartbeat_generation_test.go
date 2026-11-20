package hunter

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func registerHeartbeatGeneration(t *testing.T, m *Manager, version uint32) *ConnectedHunter {
	t.Helper()
	h, _, err := m.Register("edge", "host", nil, nil, ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, HeartbeatGenerationVersion: version})
	require.NoError(t, err)
	return h
}

func TestHeartbeatGenerationReplacesIdentityWithoutExposingStatusToken(t *testing.T) {
	m := NewManager("central", 0, nil)
	first := registerHeartbeatGeneration(t, m, heartbeat.Version)
	token := first.HeartbeatGeneration()
	require.Len(t, token, heartbeat.GenerationSize)
	require.Equal(t, heartbeat.Version, first.HeartbeatGenerationVersion())
	token[0] ^= 1
	require.NotEqual(t, token, first.HeartbeatGeneration(), "registration response receives detached token bytes")
	token = first.HeartbeatGeneration()
	snapshot := m.GetAll("")[0]
	require.Empty(t, snapshot.HeartbeatGeneration())
	require.Zero(t, snapshot.HeartbeatGenerationVersion())
	require.Nil(t, snapshot.heartbeatStream)
	contract, err := m.AdmitHeartbeatStream("edge", token)
	require.NoError(t, err)
	_, err = m.AdmitHeartbeatStream("edge", token)
	require.ErrorIs(t, err, ErrHeartbeatStreamActive)
	_, err = m.UpdateHeartbeatForRegistration(contract, "edge", token, 10, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{PacketsCaptured: 7})
	require.NoError(t, err)
	second := registerHeartbeatGeneration(t, m, heartbeat.Version)
	require.NotEqual(t, token, second.HeartbeatGeneration())
	before := m.GetAll("")[0]
	_, err = m.UpdateHeartbeatForRegistration(contract, "edge", token, 20, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{PacketsCaptured: 99})
	require.ErrorIs(t, err, ErrHeartbeatRegistration)
	require.Equal(t, before, m.GetAll("")[0], "old stream cannot change health, counters, report lifetime, or receive freshness")
	_, err = m.AdmitHeartbeatStream("edge", token)
	require.ErrorIs(t, err, ErrHeartbeatRegistration, "delayed first heartbeat cannot join a replacement registration")
	current, err := m.AdmitHeartbeatStream("edge", second.HeartbeatGeneration())
	require.NoError(t, err)
	m.ReleaseHeartbeatStream(contract)
	_, err = m.AdmitHeartbeatStream("edge", second.HeartbeatGeneration())
	require.ErrorIs(t, err, ErrHeartbeatStreamActive, "old stream cleanup cannot clear replacement stream")
	m.ReleaseHeartbeatStream(current)
	m.ReleaseHeartbeatStream(current)
	_, err = m.UpdateHeartbeatForRegistration(current, "edge", second.HeartbeatGeneration(), 30, management.HunterStatus_STATUS_HEALTHY, nil)
	require.ErrorIs(t, err, ErrHeartbeatRegistration)
	reopened, err := m.AdmitHeartbeatStream("edge", second.HeartbeatGeneration())
	require.NoError(t, err)
	defer m.ReleaseHeartbeatStream(reopened)
	for _, report := range []struct {
		id         string
		generation []byte
	}{
		{"unknown", second.HeartbeatGeneration()}, {"edge", nil}, {"edge", bytes.Repeat([]byte{1}, heartbeat.GenerationSize)}, {"edge", []byte{1}},
	} {
		_, err = m.UpdateHeartbeatForRegistration(reopened, report.id, report.generation, 40, management.HunterStatus_STATUS_HEALTHY, nil)
		require.ErrorIs(t, err, ErrHeartbeatRegistration)
	}
	require.Equal(t, before, m.GetAll("")[0])
	_, err = m.UpdateHeartbeatForRegistration(reopened, "edge", second.HeartbeatGeneration(), 50, management.HunterStatus_STATUS_ERROR, nil)
	require.NoError(t, err)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.GetAll("")[0].Status)
	require.False(t, m.GetAll("")[0].StatsReported, "health without stats retains independent report availability")
}

func TestLegacyHeartbeatContractCannotCrossRegistrationReplacement(t *testing.T) {
	m := NewManager("central", 0, nil)
	registerHeartbeatGeneration(t, m, 0)
	_, err := m.AdmitHeartbeatStream("edge", []byte{1})
	require.ErrorIs(t, err, ErrHeartbeatRegistration)
	old, err := m.AdmitHeartbeatStream("edge", nil)
	require.NoError(t, err)
	registerHeartbeatGeneration(t, m, 0)
	_, err = m.UpdateHeartbeatForRegistration(old, "edge", nil, 1, management.HunterStatus_STATUS_HEALTHY, nil)
	require.ErrorIs(t, err, ErrHeartbeatRegistration)
	// A legacy delayed first report has no on-wire generation and intentionally
	// retains the weaker compatibility guarantee after a new legacy registration.
	legacy, err := m.AdmitHeartbeatStream("edge", nil)
	require.NoError(t, err)
	modern := registerHeartbeatGeneration(t, m, heartbeat.Version)
	_, err = m.UpdateHeartbeatForRegistration(legacy, "edge", nil, 2, management.HunterStatus_STATUS_HEALTHY, nil)
	require.ErrorIs(t, err, ErrHeartbeatRegistration)
	_, err = m.AdmitHeartbeatStream("edge", nil)
	require.ErrorIs(t, err, ErrHeartbeatRegistration)
	_, err = m.AdmitHeartbeatStream("edge", modern.HeartbeatGeneration())
	require.NoError(t, err)
}

func TestHeartbeatFreshnessUsesReceiverClockForReportsAndPacketTraffic(t *testing.T) {
	m := NewManager("central", 0, nil)
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	h := registerHeartbeatGeneration(t, m, heartbeat.Version)
	stream, err := m.AdmitHeartbeatStream("edge", h.HeartbeatGeneration())
	require.NoError(t, err)
	require.Equal(t, now.UnixNano(), h.LastHeartbeat)
	for _, sender := range []int64{1 << 62, -1 << 62, 0} {
		now = now.Add(time.Second)
		_, err = m.UpdateHeartbeatForRegistration(stream, "edge", h.HeartbeatGeneration(), sender, management.HunterStatus_STATUS_HEALTHY, nil)
		require.NoError(t, err)
		require.Equal(t, now.UnixNano(), m.GetAll("")[0].LastHeartbeat)
		require.Zero(t, m.MarkStale(2*time.Second))
	}
	now = now.Add(2 * time.Second)
	require.Zero(t, m.MarkStale(2*time.Second), "preserve strict existing timeout boundary")
	now = now.Add(time.Nanosecond)
	require.Equal(t, 1, m.MarkStale(2*time.Second), "future sender timestamp cannot pin readiness")
	now = now.Add(time.Second)
	packets, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	require.NoError(t, m.RecordPacketReceipt(context.Background(), "edge", packets, 1))
	require.Equal(t, now.UnixNano(), m.GetAll("")[0].LastHeartbeat)
	require.Empty(t, m.RemoveStale(2*time.Second))
	now = now.Add(2*time.Second + time.Nanosecond)
	require.Equal(t, []string{"edge"}, m.RemoveStale(2*time.Second))
	registerHeartbeatGeneration(t, m, heartbeat.Version)
	before := m.GetAll("")[0]
	_, err = m.UpdateHeartbeatForRegistration(stream, "edge", h.HeartbeatGeneration(), 1<<62, management.HunterStatus_STATUS_HEALTHY, nil)
	require.ErrorIs(t, err, ErrHeartbeatRegistration)
	require.Equal(t, before, m.GetAll("")[0])
}

func TestUnsupportedHeartbeatVersionLeavesRegistrationUntouched(t *testing.T) {
	m := NewManager("central", 0, nil)
	original := registerHeartbeatGeneration(t, m, heartbeat.Version)
	_, _, err := m.Register("edge", "replacement", nil, nil, ForwardingContract{HeartbeatGenerationVersion: heartbeat.Version + 1})
	require.Error(t, err)
	current, ok := m.Get("edge")
	require.True(t, ok)
	require.Same(t, original, current)
}

type orderedHeartbeatPublisher struct {
	mu      sync.Mutex
	updates []*management.TopologyUpdate
	entered chan struct{}
	release chan struct{}
	observe func()
}

func (p *orderedHeartbeatPublisher) PublishTopologyUpdate(update *management.TopologyUpdate) {
	if p.observe != nil {
		p.observe()
	}
	if update.GetHunterStatusChanged().GetNewStatus() == management.HunterStatus_STATUS_HEALTHY && update.GetHunterStatusChanged() != nil {
		close(p.entered)
		<-p.release
	}
	p.mu.Lock()
	p.updates = append(p.updates, proto.Clone(update).(*management.TopologyUpdate))
	p.mu.Unlock()
}

func TestHeartbeatPublicationCannotArriveAfterReplacementRegistration(t *testing.T) {
	m := NewManager("central", 0, nil)
	publisher := &orderedHeartbeatPublisher{entered: make(chan struct{}), release: make(chan struct{}), observe: func() { m.GetHealthStats() }}
	m.SetTopologyPublisher(publisher)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(publisher.release) }) }
	t.Cleanup(release)
	original := registerHeartbeatGeneration(t, m, heartbeat.Version)
	stream, err := m.AdmitHeartbeatStream("edge", original.HeartbeatGeneration())
	require.NoError(t, err)
	updated := make(chan error, 1)
	go func() {
		_, err := m.UpdateHeartbeatForRegistration(stream, "edge", original.HeartbeatGeneration(), 1, management.HunterStatus_STATUS_HEALTHY, nil)
		updated <- err
	}()
	select {
	case <-publisher.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("old report did not reach publisher")
	}
	replacement := make(chan *ConnectedHunter, 1)
	registered := make(chan error, 1)
	go func() {
		h, _, err := m.Register("edge", "replacement", nil, nil, ForwardingContract{HeartbeatGenerationVersion: heartbeat.Version})
		replacement <- h
		registered <- err
	}()
	// The old callback holds publication ownership but releases the storage lock.
	current, ok := m.Get("edge")
	require.True(t, ok)
	require.Same(t, original, current)
	if m.publicationMu.TryLock() {
		m.publicationMu.Unlock()
		t.Fatal("accepted old publication must own replacement ordering")
	}
	release()
	require.NoError(t, <-updated)
	var next *ConnectedHunter
	select {
	case next = <-replacement:
	case <-time.After(3 * time.Second):
		t.Fatal("replacement stayed blocked after publication completed")
	}
	require.NoError(t, <-registered)
	require.Equal(t, management.HunterStatus_STATUS_WARNING, next.Status)
	publisher.mu.Lock()
	require.Len(t, publisher.updates, 3)
	require.Equal(t, management.HunterStatus_STATUS_HEALTHY, publisher.updates[1].GetHunterStatusChanged().NewStatus)
	require.Equal(t, management.HunterStatus_STATUS_WARNING, publisher.updates[2].GetHunterConnected().Hunter.Status)
	publisher.mu.Unlock()
	_, err = m.UpdateHeartbeatForRegistration(stream, "edge", original.HeartbeatGeneration(), 2, management.HunterStatus_STATUS_HEALTHY, nil)
	require.ErrorIs(t, err, ErrHeartbeatRegistration)
	require.Len(t, publisher.updates, 3, "rejected stale report publishes nothing")
}

// Capture the pre-wait eligibility observation before notifying the test. This
// lets cancellation occur after the initial check but before owner gates open.
type observedHeartbeatContext struct {
	context.Context
	checked chan struct{}
	once    sync.Once
}

func (c *observedHeartbeatContext) Err() error {
	err := c.Context.Err()
	c.once.Do(func() { close(c.checked) })
	return err
}

func TestHeartbeatContextCancellationDuringPublicationWaitDoesNotMutate(t *testing.T) {
	for _, operation := range []string{"register", "claim stream", "apply heartbeat"} {
		t.Run(operation, func(t *testing.T) {
			m := NewManager("central", 0, nil)
			publisher := &registrationHealthTopology{}
			m.SetTopologyPublisher(publisher)
			h := registerHeartbeatGeneration(t, m, heartbeat.Version)
			var stream *HeartbeatStreamContract
			if operation == "apply heartbeat" {
				var err error
				stream, err = m.AdmitHeartbeatStream("edge", h.HeartbeatGeneration())
				require.NoError(t, err)
			}
			before := m.GetAll("")[0]
			priorEvents := len(publisher.updates)
			lifetime, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := &observedHeartbeatContext{Context: lifetime, checked: make(chan struct{})}
			m.publicationMu.Lock()
			locked := true
			defer func() {
				if locked {
					m.publicationMu.Unlock()
				}
			}()
			result := make(chan error, 1)
			go func() {
				var err error
				switch operation {
				case "register":
					_, _, err = m.RegisterContext(ctx, "edge", "cancelled replacement", nil, nil, ForwardingContract{HeartbeatGenerationVersion: heartbeat.Version})
				case "claim stream":
					_, err = m.AdmitHeartbeatStreamContext(ctx, "edge", h.HeartbeatGeneration())
				case "apply heartbeat":
					_, err = m.UpdateHeartbeatForRegistrationContext(ctx, stream, "edge", h.HeartbeatGeneration(), 1<<62, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{PacketsCaptured: 99})
				}
				result <- err
			}()
			<-ctx.checked
			cancel()
			m.publicationMu.Unlock()
			locked = false
			require.ErrorIs(t, <-result, context.Canceled)
			require.Equal(t, before, m.GetAll("")[0], "cancelled work cannot alter report lifetime, health, counters or receiver freshness")
			require.Len(t, publisher.updates, priorEvents, "cancelled work cannot publish a stale event")
			current, ok := m.Get("edge")
			require.True(t, ok)
			require.Same(t, h, current)
			if operation == "claim stream" {
				owner, err := m.AdmitHeartbeatStream("edge", h.HeartbeatGeneration())
				require.NoError(t, err, "cancelled admission cannot retain stream ownership")
				m.ReleaseHeartbeatStream(owner)
			}
			if stream != nil {
				m.ReleaseHeartbeatStream(stream)
			}
		})
	}
}
