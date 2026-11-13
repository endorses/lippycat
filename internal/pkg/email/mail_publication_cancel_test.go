//go:build hunter || all

package email

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestMailPublicationCancellationReleasesParkedProofAndOriginal(t *testing.T) {
	testMailPublicationTerminalStop(t, false)
}

func TestMailPublicationClosedStoreReleasesParkedProofAndOriginal(t *testing.T) {
	testMailPublicationTerminalStop(t, true)
}

func testMailPublicationTerminalStop(t *testing.T, closeStore bool) {
	t.Helper()
	s, p := publicationStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.ctx = ctx
	a := s.Open(MailSessionKey{Flow: "pending predecessor"}, time.Now())
	b := s.Open(MailSessionKey{Flow: "completed successor"}, time.Now())
	require.NotNil(t, a)
	require.NotNil(t, b)
	require.True(t, s.Buffer(a, mailStorePacket("pending"), time.Now()))
	require.True(t, s.Buffer(b, mailStorePacket("ready"), time.Now()))
	lease := s.Acquire(b, 0)
	require.NotNil(t, lease)
	proof := s.ReservePublicationMetadata(b, 16)
	require.NotNil(t, proof)
	var published, released atomic.Int32
	selected := MailSelectedContribution{Bytes: 16, ForwardRetained: func(_ capture.PacketInfo, _ *data.PacketMetadata, _ func() bool, release func()) error {
		published.Add(1)
		release()
		return nil
	}}
	require.True(t, s.parkPublication(b, lease.Packets()[0], nil, selected, func() bool { return true }, proof, func() {
		released.Add(1)
		_ = s.Stats() // Cleanup callbacks must be able to reenter accounting.
		lease.Release()
		p.requestPublication()
	}))
	s.End(b)
	p.drainPublication()
	require.Zero(t, published.Load(), "the incomplete predecessor still owns the frontier")
	require.Positive(t, s.Stats().RetainedBytes)
	if closeStore {
		s.Close()
	} else {
		cancel()
	}
	s.Discard(a)
	s.End(a)
	p.joinPublication()
	require.Zero(t, published.Load(), "terminal stop must discard parked publications before calling the producer")
	require.EqualValues(t, 1, released.Load())
	s.mu.Lock()
	proofReleased, proofBytes := proof.released, proof.bytes
	s.mu.Unlock()
	require.True(t, proofReleased)
	require.Zero(t, proofBytes)
	require.Zero(t, s.Stats().RetainedBytes)
	require.Zero(t, s.Stats().TotalPackets)
	require.Zero(t, s.Stats().ActiveBuffers)
	p.joinPublication()
	s.Clear()
	require.EqualValues(t, 1, released.Load(), "repeated terminal cleanup must not release custody twice")
}
